import com.google.gson.*;
import ghidra.GhidraApplicationLayout;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.util.importer.AutoImporter;
import ghidra.app.util.importer.MessageLog;
import ghidra.app.util.Option;
import ghidra.app.util.bin.ByteProvider;
import ghidra.app.util.bin.RandomAccessByteProvider;
import ghidra.app.util.opinion.LoadResults;
import ghidra.app.util.opinion.LoadSpec;
import ghidra.app.util.opinion.Loader;
import ghidra.program.model.lang.*;
import ghidra.program.util.DefaultLanguageService;
import ghidra.util.classfinder.ClassSearcher;
import java.math.BigInteger;
import ghidra.framework.*;
import ghidra.framework.client.*;
import ghidra.framework.data.*;
import ghidra.framework.model.*;
import ghidra.framework.project.DefaultProjectManager;
import ghidra.framework.store.ItemCheckoutStatus;
import ghidra.framework.store.LockException;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Program;
import ghidra.util.task.*;
import java.io.IOException;
import java.io.PrintStream;
import java.nio.charset.StandardCharsets;
import java.nio.file.*;
import java.util.*;
import java.util.concurrent.TimeUnit;

/**
 * Working-copy operations (#161). One request on stdin, one `INSIGHT_WC <json>` line on stdout.
 * Every answer is read from Ghidra (repository versions, checkout, modified flag); nothing else is stored.
 * A working copy is the Ghidra project `wc` in its root directory, holding one checkout of one program.
 */
public final class InsightWcOps {
    static final TaskMonitor MONITOR=TaskMonitor.DUMMY;
    // The host runs concurrent requests on different threads; worker requests are sequential.
    private static final ThreadLocal<java.util.function.BiConsumer<String,Map<String,Object>>> mergeTrace=new ThreadLocal<>();
    static void phase(String phase,Map<String,Object> fields){
        var trace=mergeTrace.get();if(trace!=null)trace.accept(phase,fields);
    }
    /** The cancel flag of the request on this thread (#220), set when the owner sends `cancel` for it. */
    static final ThreadLocal<java.util.concurrent.atomic.AtomicBoolean> cancel=new ThreadLocal<>();
    /** The last merge on this thread: whether its result differs from the latest version, and what Ghidra told, e.g. an item merged under another name. */
    record Merged(boolean changed,List<String> notes){}
    static final ThreadLocal<Merged> merged=new ThreadLocal<>();
    /** Set while a check-in on this thread must not become a merge (`LostEdits`). */
    static final ThreadLocal<Boolean> noMerge=ThreadLocal.withInitial(()->false);
    static Map<String,Object> versionResult(String state,int version,String more){
        var notes=new ArrayList<String>(merged.get()==null?List.of():merged.get().notes());merged.remove();if(more!=null)notes.add(more);
        var result=new LinkedHashMap<String,Object>(Map.of("state",state,"version",version));
        if(!notes.isEmpty())result.put("notes",notes);
        return result;
    }
    static Map<String,Object> reopen(String reason){
        phase("workerDeclined",Map.of("reason",reason));return Map.of("state","reopen");
    }
    static Map<String,Object> errorFields(Throwable failure){
        var fields=new LinkedHashMap<String,Object>();
        fields.put("exception",failure.getClass().getName());
        var cause=failure.getCause();
        if(cause!=null)fields.put("causeClass",cause.getClass().getName());
        var frames=(cause==null?failure:cause).getStackTrace();
        if(frames.length>0){
            var frame=frames[0];
            fields.put("javaSite",frame.getClassName()+"#"+frame.getMethodName()+":"+frame.getLineNumber());
        }
        return fields;
    }
    /** Keep Ghidra's progress boundaries, without retaining its free-form messages or file names. */
    static TaskMonitor checkinMonitor(){
        var trace=mergeTrace.get();if(trace==null)return MONITOR;
        return new ghidra.util.task.WrappingTaskMonitor(MONITOR){
            // In 12.1.2 LocalManagedBufferFile.createNewVersion copies the changed database
            // blocks, then the change-data file. LocalBufferFile.copyFile reports blocks + 2.
            int nextCopy;String copy;long maximum,started;
            @Override public void setMessage(String message){
                super.setMessage(message);
                if("Opening versioned file for update...".equals(message))trace.accept("openingVersion",Map.of());
                if("Creating new file version...".equals(message)){nextCopy=1;trace.accept("creatingVersion",Map.of());}
                if("Updating local checkout file...".equals(message))trace.accept("updatingCheckout",Map.of());
            }
            @Override public void initialize(long max){
                super.initialize(max);
                if(nextCopy==0)return;
                copy=nextCopy==1?"programBlocks":"changeData";nextCopy=nextCopy==1?2:0;
                maximum=max;started=System.nanoTime();
                trace.accept("copyStarted",Map.of("part",copy,"blocks",max-2));
            }
            @Override public void setProgress(long value){
                super.setProgress(value);
                if(copy!=null&&value==maximum){
                    trace.accept("copyFinished",Map.of("part",copy,"durationMs",(System.nanoTime()-started)/1_000_000));
                    copy=null;
                }
            }
        };
    }
    static <T> T traced(JsonObject request,java.io.PrintStream out,Long hostRequest,
            java.util.concurrent.Callable<T> operation)throws Exception {
        if(!request.has("traceMerge"))return operation.call();
        long pid=ProcessHandle.current().pid();
        mergeTrace.set((phase,data)->{
            var fields=new LinkedHashMap<String,Object>(data);
            fields.put("nativeAtMs",System.currentTimeMillis());fields.put("nativePid",pid);
            fields.put("javaThreadId",Thread.currentThread().threadId());
            var frame=new LinkedHashMap<String,Object>();frame.put("phase",phase);frame.put("data",fields);
            if(hostRequest!=null)frame.put("id",hostRequest);
            out.println((hostRequest==null?"INSIGHT_WC_PROGRESS ":"INSIGHT_HOST ")+GSON.toJson(frame));
        });
        try{return operation.call();}
        catch(Exception|Error failure){
            phase("nativeFailure",errorFields(failure));
            throw failure;
        }finally{mergeTrace.remove();}
    }
    /**
     * Saves an open program into its working copy (#198). Ghidra prepares each next save in the background (the
     * pre-save copy); when that copy fails, e.g. the disk was full, it is not prepared again while the program stays open
     * and every save fails with "Save not allowed". It is started again here, so the save goes through once space is back.
     */
    static void save(Program program,String comment)throws Exception {
        if(!program.isChanged())return;
        restartFailedPreSave((ProgramDB)program);
        // As GhidraMCP's save did: analysis first, and a transaction in progress (GUI, a script) is waited out.
        // Finished analysis writes its times into the program, which needs a transaction.
        int analysis=program.startTransaction("Analysis");
        try{AutoAnalysisManager.getAnalysisManager(program).waitForAnalysis(null,MONITOR);}finally{program.endTransaction(analysis,true);}
        for(int attempt=1;;attempt++){
            try{program.save(comment,MONITOR);return;}
            catch(IOException failure){
                String message=String.valueOf(failure.getMessage());
                // A transaction that stays open is a failure to report, not work to wait for (a GUI dialog, a stuck script).
                if(message.startsWith("Unable to lock due to active transaction")){
                    if(attempt<4){Thread.sleep(250);continue;}
                    throw new IOException("A transaction is open in Ghidra on "+program.getDomainFile().getPathname()+" (a GUI dialog or a running script); finish it and save again.",failure);
                }
                if(message.equals("File is read-only")||message.equals("Save not allowed"))
                    throw new IOException("Ghidra could not prepare saving "+program.getDomainFile().getPathname()+" (is the disk full?). Free space and save again: ghidra merge, or ghidra close without --release.",failure);
                throw failure;
            }
        }
    }
    /** Restarts the pre-save copy only after it failed; under the buffer manager's lock, as its own save holds it. */
    static void restartFailedPreSave(ProgramDB program)throws Exception {
        var field=db.DBHandle.class.getDeclaredField("bufferMgr");field.setAccessible(true);
        var buffers=(db.buffers.BufferMgr)field.get(program.getDBHandle());
        synchronized(buffers){
            if(!(buffers.getSourceFile() instanceof db.buffers.LocalManagedBufferFile source))return;
            synchronized(source){
                var failed=db.buffers.LocalManagedBufferFile.class.getDeclaredField("preSaveFailed");failed.setAccessible(true);
                if(!failed.getBoolean(source)||source.canSave())return;
                var start=db.buffers.LocalManagedBufferFile.class.getDeclaredMethod("startPreSave");start.setAccessible(true);start.invoke(source);
            }
        }
    }
    /**
     * A merge that failed part-way (e.g. the disk was full) can leave Ghidra's hidden temporary item
     * `.ghidra.<name>.merge` while the project stays open; the next Update then fails with DuplicateFileException (#198).
     * It holds nothing to keep (Ghidra itself drops hidden items when the project is opened again).
     */
    static void dropFailedMerge(Project project,DomainFile file)throws IOException {
        var item=((DefaultProjectData)project.getProjectData()).getPrivateFileSystem().getItem(file.getParent().getPathname(),
            ghidra.framework.store.local.LocalFileSystem.HIDDEN_ITEM_PREFIX+file.getName()+".merge");
        if(item!=null)item.delete(-1,ClientUtil.getUserName());
    }
    static final String PROJECT="wc";
    static final Gson GSON=new GsonBuilder().serializeNulls().create();
    /** A refusal with a stable code; the working copy is left as it was. */
    static final class Refusal extends RuntimeException {final String code;Refusal(String code,String message){super(message);this.code=code;}}
    /**
     * A failure as an agent needs it to decide what to do: every exception of the cause chain with its message, and the
     * top frames of the innermost one when that has no message (e.g. a NullPointerException deep in Ghidra).
     */
    static String describe(Throwable failure){
        var text=new StringBuilder();Throwable last=failure;
        for(Throwable t=failure;t!=null;t=t.getCause()==t?null:t.getCause()){
            if(text.length()>0)text.append(" <- caused by ");
            text.append(t.getClass().getName());if(t.getMessage()!=null&&!t.getMessage().isBlank())text.append(": ").append(t.getMessage());
            for(Throwable cleanup:t.getSuppressed())text.append(" [suppressed: ").append(cleanup).append("]");
            last=t;
        }
        if(last.getMessage()==null||last.getMessage().isBlank()){
            var frames=last.getStackTrace();
            for(int i=0;i<Math.min(5,frames.length);i++)text.append(i==0?" at ":" <- ").append(frames[i]);
        }
        return text.toString();
    }
    static final class Manager extends DefaultProjectManager {Manager(){super();}}
    static final class Factory extends ghidra.program.database.GhidraProgramMultiUserMergeManagerFactory {
        @Override protected DomainObjectMergeManager doGetMergeManager(DomainObject result,DomainObject mine,DomainObject original,DomainObject latest){
            // A GUI worker keeps Ghidra's own merge window: it resolves conflicts, for a check-in here and for the person in it.
            return ghidra.util.SystemUtilities.isInHeadlessMode()
                ?new InsightWcMerge((Program)result,(Program)mine,(Program)original,(Program)latest,((ProgramDB)latest).getChanges(),((ProgramDB)mine).getChanges())
                :new InsightWcMerge.Window((Program)result,(Program)mine,(Program)original,(Program)latest,((ProgramDB)latest).getChanges(),((ProgramDB)mine).getChanges());
        }
    }
    static String text(JsonObject q,String name){if(!q.has(name)||q.get(name).isJsonNull())throw new Refusal("invalid","Missing "+name);return q.get(name).getAsString();}
    static String parent(String path){int at=path.lastIndexOf('/');return at<=0?"/":path.substring(0,at);}
    static String leaf(String path){return path.substring(path.lastIndexOf('/')+1);}
    static void require(boolean value,String reason){if(!value)throw new IllegalStateException(reason);}

    private static boolean registered;
    static synchronized void initialize()throws Exception {
        if(!Application.isInitialized())Application.initializeApplication(new GhidraApplicationLayout(),new HeadlessGhidraApplicationConfiguration());
        if(!registered){
            Class.forName("ghidra.program.database.ProgramMultiUserMergeManagerFactory");
            PluggableServiceRegistry.registerPluggableService(ghidra.program.database.ProgramMultiUserMergeManagerFactory.class,new Factory());registered=true;
        }
    }
    static RepositoryAdapter repository(JsonObject q)throws Exception {
        String host=text(q,"host");int port=q.get("port").getAsInt();
        RepositoryServerAdapter server=ClientUtil.getRepositoryServer(host,port,true);
        if(server==null||!server.isConnected())throw new Refusal("unavailable","Ghidra Server "+host+":"+port+" is not reachable");
        RepositoryAdapter repository=server.getRepository(text(q,"repository"));
        try{if(repository==null)throw new RepositoryNotFoundException(text(q,"repository"));repository.connect();}
        catch(RepositoryNotFoundException absent){throw new Refusal("not_found","Repository "+text(q,"repository")+" does not exist on "+host+":"+port);}
        if(!repository.isConnected())throw new Refusal("unavailable","Repository "+text(q,"repository")+" is not reachable");
        return repository;
    }
    static ProjectLocator locator(JsonObject q){return new ProjectLocator(Path.of(text(q,"root")).toAbsolutePath().toString(),PROJECT);}
    /** Opens the copy for writing; a running worker holds Ghidra's project lock. */
    static Project open(ProjectLocator locator)throws Exception {
        try{return new Manager().openProject(locator,false,false);}
        catch(LockException busy){throw new Refusal("busy","The working copy is open in a running worker; stop the worker first");}
    }
    /** The repository identity is the name; its address is whatever the hub reports now. Returns the project bound to the repository at its current address; Ghidra applies a new address on reopen. */
    static Project bind(Project project,RepositoryAdapter repository)throws Exception {
        ProjectData data=project.getProjectData();RepositoryAdapter bound=data.getRepository();
        if(bound==null)throw new Refusal("invalid","The working copy is not a shared project");
        if(!bound.getName().equals(repository.getName()))throw new Refusal("invalid","The working copy belongs to repository "+bound.getName());
        ServerInfo was=bound.getServerInfo(),now=repository.getServerInfo();
        if(was.getServerName().equalsIgnoreCase(now.getServerName())&&was.getPortNumber()==now.getPortNumber()){
            if(!bound.isConnected())bound.connect();
            return project;
        }
        if(data.hasInvalidCheckouts(data.findCheckedOutFiles(MONITOR),repository,MONITOR))
            throw new Refusal("invalid","The repository at "+now+" does not know the checkouts of this working copy");
        data.updateRepositoryInfo(repository,false,MONITOR);
        ProjectLocator locator=project.getProjectLocator();project.close();
        if(!repository.isConnected())repository.connect();
        Project reopened=open(locator);RepositoryAdapter rebound=reopened.getProjectData().getRepository();
        if(rebound!=null&&!rebound.isConnected())rebound.connect();
        return reopened;
    }
    /**
     * The project's own repository adapter, connected, when the copy is bound to the requested repository at the requested
     * address: the operation then needs no second connection. Null when the address changed (the caller re-binds).
     */
    static RepositoryAdapter boundRepository(Project project,JsonObject q)throws Exception {
        RepositoryAdapter bound=project.getProjectData().getRepository();
        if(bound==null)throw new Refusal("invalid","The working copy is not a shared project");
        if(!bound.getName().equals(text(q,"repository")))throw new Refusal("invalid","The working copy belongs to repository "+bound.getName());
        String host=text(q,"host");int port=q.get("port").getAsInt();ServerInfo was=bound.getServerInfo();
        if(!was.getServerName().equalsIgnoreCase(host)||was.getPortNumber()!=port)return null;
        try{if(!bound.isConnected())bound.connect();}
        catch(RepositoryNotFoundException absent){throw new Refusal("not_found","Repository "+bound.getName()+" does not exist on "+host+":"+port);}
        catch(java.io.IOException unreachable){throw new Refusal("unavailable","Ghidra Server "+host+":"+port+" is not reachable");}
        if(!bound.isConnected())throw new Refusal("unavailable","Repository "+bound.getName()+" is not reachable");
        return bound;
    }
    static DomainFile file(Project project,String path){
        DomainFile file=project.getProjectData().getFile(path);
        if(file==null){project.getProjectData().refresh(false);file=project.getProjectData().getFile(path);}
        return file;
    }
    /** Ghidra recovery data of an interrupted session is applied and saved into the working copy. */
    static void recover(DomainFile file)throws Exception {
        if(!file.canRecover())return;
        Object consumer=new Object();DomainObject program=file.getDomainObject(consumer,false,true,MONITOR);
        try{
            try{save((Program)program,"Recovered unsaved changes");}
            catch(Throwable failure){
                // Releasing an unsaved recovered program deletes Ghidra's recovery data; keep it for the next attempt.
                failure.printStackTrace(System.err);System.err.flush();Runtime.getRuntime().halt(70);
            }
        }finally{program.release(consumer);}
    }
    /**
     * Ends the copy's checkout and deletes its private file. In a long-lived process Ghidra may still hold that file's
     * handles for a moment after an earlier operation (buffer files left to the collector, see InsightNativeHost), which
     * Windows reports as in use. Ghidra ends the server checkout before it deletes the file, so only the deletion is
     * left then: collect and delete the private file, for up to five seconds. A running worker never gets here: it
     * holds the project lock, refused earlier as busy.
     */
    static void undoCheckout(Project project,DomainFile file,String path)throws Exception {
        try{file.undoCheckout(false,true);return;}
        catch(ghidra.util.exception.FileInUseException inUse){
            var item=localItem(project,path);
            for(int attempt=0;;attempt++){
                System.gc();Thread.sleep(200);
                try{item.delete(-1,ClientUtil.getUserName());break;}
                catch(ghidra.util.exception.FileInUseException again){if(attempt>=25)throw again;}
            }
            project.getProjectData().refresh(true);
        }
    }
    /**
     * A fresh checkout of the copy's file. When Ghidra refuses it, the server checkouts an interrupted checkout of this
     * project directory left behind are ended and the checkout is asked once more.
     */
    static DomainFile checkout(Project project,RepositoryAdapter repository,DomainFile file,String path)throws Exception {
        try{if(file.checkout(false,MONITOR))return file(project,path);}
        catch(java.io.IOException refused){/* asked again below */}
        endStrayCheckouts(repository,project.getProjectLocator(),path,-1);
        require(file.checkout(false,MONITOR),"Ghidra refused the checkout");
        return file(project,path);
    }
    /** Server checkouts made from this project directory that the copy does not hold (an interrupted checkout). */
    static void endStrayCheckouts(RepositoryAdapter repository,ProjectLocator locator,String path,long keep)throws Exception {
        String mine=ItemCheckoutStatus.getProjectPath(locator.toString(),false),user=repository.getUser().getName();
        for(var checkout:repository.getCheckouts(parent(path),leaf(path)))
            if(checkout.getCheckoutId()!=keep&&user.equals(checkout.getUser())&&mine.equals(checkout.getProjectPath()))
                repository.terminateCheckout(parent(path),leaf(path),checkout.getCheckoutId(),false);
    }
    static Map<String,Object> status(RepositoryAdapter repository,DomainFile file,String path)throws Exception {
        var item=repository.getItem(parent(path),leaf(path));
        if(item==null)throw new Refusal("not_found","Program "+path+" does not exist in repository "+repository.getName());
        boolean out=file!=null&&file.isCheckedOut();ItemCheckoutStatus checkout=out?file.getCheckoutStatus():null;
        Map<String,Object> result=new LinkedHashMap<>();
        // The version this copy holds: the server's record of it differs after an interrupted check-in or Update.
        result.put("checkedOut",out);result.put("version",out?file.getVersion():0);result.put("latestVersion",item.getVersion());
        result.put("modified",out&&(file.modifiedSinceCheckout()||file.canRecover()));result.put("checkoutId",out?String.valueOf(checkout.getCheckoutId()):null);
        return result;
    }
    static InsightWcMerge.Unresolved conflict(Throwable failure){
        // The person closed Ghidra's merge window: nothing was decided and the copy is as it was.
        if(failure instanceof ghidra.util.exception.CancelledException)return CANCELLED;
        for(Throwable at=failure;at!=null;at=at.getCause()==at?null:at.getCause())if(at instanceof InsightWcMerge.Unresolved unresolved)return unresolved;
        return null;
    }
    static Map<String,Object> conflictResult(InsightWcMerge.Unresolved conflict){
        return new LinkedHashMap<>(Map.of("state","conflict","conflicts",1,"summary","Ghidra needs a decision: "+conflict.getMessage()));
    }

    /**
     * Names the check-in of one checkout and local version in its version comment. A version whose comment carries the
     * marker of this checkout and this local version holds exactly this copy's content.
     */
    static String checkinMarker(long checkoutId,int localVersion){return "[insight checkout "+checkoutId+" local "+localVersion+"]";}
    /**
     * The checked-out file in the working copy: its checkout version is the base this copy holds (the server's checkout
     * record may differ), its current version rises with every save into the working copy.
     */
    static ghidra.framework.store.FolderItem localItem(Project project,String path)throws Exception {
        var item=((DefaultProjectData)project.getProjectData()).getPrivateFileSystem().getItem(parent(path),leaf(path));
        if(item==null)throw new IllegalStateException("The working copy has no local file for "+path);
        return item;
    }
    /**
     * The newest server version after the copy's own base that this checkout checked in: an earlier check-in whose reply
     * was lost after the server committed it. The server advanced this checkout's record when it created the version;
     * Ghidra updates the local checkout only after the reply, so the copy still has its old base and all its changes.
     * `state` is the local version that was published, `whole` that no other user's version is merged into it: then it
     * holds exactly the state the copy had.
     */
    record Lost(int version,int state,boolean whole){}
    static Lost lostCheckin(DomainFile file,int base,String user,long checkoutId)throws Exception {
        var marked=java.util.regex.Pattern.compile(java.util.regex.Pattern.quote("[insight checkout "+checkoutId+" local ")+"(\\d+)\\]$");
        int newest=0,state=0,count=0;
        for(var version:file.getVersionHistory()){
            var mark=version.getComment()==null?null:marked.matcher(version.getComment());
            if(version.getVersion()<=base||!user.equals(version.getUser())||mark==null||!mark.find())continue;
            count++;if(version.getVersion()>newest){newest=version.getVersion();state=Integer.parseInt(mark.group(1));}
        }
        return newest==0?null:new Lost(newest,state,count==newest-base);
    }
    static void rebase(Project project,ghidra.framework.store.FolderItem local,long checkoutId,int version,int state)throws Exception {
        local.setCheckout(checkoutId,local.isCheckedOutExclusive(),version,state);project.getProjectData().refresh(true);
    }
    /** What a copy edited after a lost check-in cannot do: Ghidra counts what it published as its new edits, and a merge would bring back what others changed in them since. */
    static final class LostEdits extends RuntimeException{}
    static Refusal lostEdits(int version){
        return new Refusal("modified","An earlier merge of this copy published version "+version+", its answer was lost, the copy was edited after it, and others published too. Ghidra "+
            "cannot tell these later edits from the published ones. The copy keeps them and nothing was published: open the latest version in a new session, make the later edits there, then drop this copy");
    }
    /** A stage left this long is an interrupted import; a younger one may belong to a concurrent import of the same user. */
    static final long STALE_STAGE_MS=3_600_000L;

    static Map<String,Object> exists(JsonObject q)throws Exception {
        String path=text(q,"programPath");RepositoryAdapter repository=repository(q);
        try{return Map.of("exists",repository.getItem(parent(path),leaf(path))!=null);}finally{repository.disconnect();}
    }
    /** Loads `input` into memory with Ghidra's best guess, or with the explicit language, compiler spec, loader and options. */
    static LoadResults<? extends DomainObject> load(JsonObject q,Path input,Object consumer)throws Exception {
        String selected=q.has("loader")?text(q,"loader"):"";Language language=null;CompilerSpec compiler=null;
        try{
            if(q.has("language"))language=DefaultLanguageService.getLanguageService().getLanguage(new LanguageID(text(q,"language")));
            else if(q.has("compilerSpec"))throw new Refusal("invalid","A compiler spec needs an explicit language");
            if(language!=null)compiler=q.has("compilerSpec")?language.getCompilerSpecByID(new CompilerSpecID(text(q,"compilerSpec"))):language.getDefaultCompilerSpec();
        }catch(LanguageNotFoundException|CompilerSpecNotFoundException unknown){throw new Refusal("invalid",unknown.getMessage());}
        if(selected.isEmpty()){
            if(q.has("loaderOptions"))throw new Refusal("invalid","Loader options need an explicit loader");
            return language==null?AutoImporter.importByUsingBestGuess(input.toFile(),null,"/",consumer,new MessageLog(),MONITOR):
                AutoImporter.importByLookingForLcs(input.toFile(),null,"/",language,compiler,consumer,new MessageLog(),MONITOR);
        }
        Loader loader=null;
        for(Loader candidate:ClassSearcher.getInstances(Loader.class))
            if(candidate.getClass().getName().equals(selected)||candidate.getClass().getSimpleName().equals(selected)||candidate.getName().equals(selected)){
                if(loader!=null)throw new Refusal("invalid","Loader "+selected+" is ambiguous");loader=candidate;}
        if(loader==null)throw new Refusal("invalid","Unknown loader "+selected+"; see ghidra formats loaders");
        ByteProvider provider=new RandomAccessByteProvider(input.toFile());
        try{
            LoadSpec spec=null;
            for(LoadSpec candidate:loader.findSupportedLoadSpecs(provider)){
                if(language!=null){spec=new LoadSpec(loader,candidate.getDesiredImageBase(),new LanguageCompilerSpecPair(language.getLanguageID(),compiler.getCompilerSpecID()),true);break;}
                if(candidate.isPreferred()&&candidate.isComplete()){spec=candidate;break;}
            }
            if(spec==null)throw new Refusal("invalid","Loader "+selected+" cannot load this file without an explicit --language");
            Language effective=language!=null?language:spec.getLanguageCompilerSpec()==null?null:DefaultLanguageService.getLanguageService().getLanguage(spec.getLanguageCompilerSpec().languageID);
            List<Option> options;
            try{options=InsightSdkFiles.configured(loader.getDefaultOptions(provider,spec,null,false,false),q.has("loaderOptions")?q.getAsJsonObject("loaderOptions"):new JsonObject(),effective==null?null:effective.getAddressFactory());}
            catch(IllegalArgumentException invalid){throw new Refusal("invalid",invalid.getMessage());}
            String error=loader.validateOptions(provider,spec,options,null);if(error!=null)throw new Refusal("invalid","Loader rejected the options: "+error);
            var loaded=loader.load(new Loader.ImporterSettings(provider,text(q,"name"),null,"/",false,spec,options,consumer,new MessageLog(),MONITOR));
            if(loaded==null)throw new Refusal("invalid","Loader "+selected+" produced no program");
            return loaded;
        }finally{provider.close();}
    }
    static void imageBase(Program program,String hex){
        int tx=program.startTransaction("Initial image base");boolean ok=false;
        try{program.setImageBase(program.getAddressFactory().getDefaultAddressSpace().getAddress(new BigInteger(hex,16).longValue()),true);ok=true;}
        catch(Exception invalid){throw new Refusal("invalid","Image base "+hex+" cannot be applied: "+invalid.getMessage());}
        finally{program.endTransaction(tx,ok);}
    }
    /** After a refused publish: removes this user's stages of the program that interrupted imports left behind. */
    static void sweepStages(RepositoryAdapter repository,String folderPath,String prefix,Exception refused){
        try{
            long now=System.currentTimeMillis();
            for(var item:repository.getItemList(folderPath)){
                String found=item.getName();
                if(!(found.equals(prefix)||found.startsWith(prefix+"_"))||now-item.getVersionTime()<STALE_STAGE_MS)continue;
                try{
                    for(var held:repository.getCheckouts(folderPath,found))repository.terminateCheckout(folderPath,found,held.getCheckoutId(),false);
                    repository.deleteItem(folderPath,found,-1);
                }catch(java.io.IOException gone){/* removed concurrently */}
            }
        }catch(Exception sweep){refused.addSuppressed(sweep);}
    }
    /** Import into memory, publish under a per-client stage name, then move it into place: the server move refuses an existing item. */
    static Map<String,Object> importPublish(JsonObject q)throws Exception {
        String path=text(q,"programPath"),folderPath=parent(path),name=leaf(path);
        RepositoryAdapter repository=repository(q);Project project=null;
        try{
            var present=repository.getItem(folderPath,name);
            if(present!=null)return Map.of("state","exists","version",present.getVersion());
            // One stage name per attempt: two imports of the same user (another session or process) never share a stage.
            String prefix="__insight_stage_"+repository.getUser().getName()+"_"+name,stage=prefix+"_"+UUID.randomUUID().toString().replace("-","").substring(0,16);
            Path temp=Path.of(text(q,"temp")),input=temp.resolve("input").resolve(text(q,"name").replaceAll("[\\\\/:*?\"<>|\\x00-\\x1f]","_"));
            Files.createDirectories(input.getParent());Files.copy(Path.of(text(q,"file")),input,StandardCopyOption.REPLACE_EXISTING);
            Object consumer=new Object();DomainFile created;
            var loaded=load(q,input,consumer);
            try{
                if(loaded==null||loaded.size()<1||!(loaded.getPrimaryDomainObject() instanceof Program))throw new Refusal("invalid","Ghidra could not import "+text(q,"name"));
                Program program=(Program)loaded.getPrimaryDomainObject();
                if(q.has("imageBase"))imageBase(program,text(q,"imageBase"));
                if(q.get("analysis").getAsBoolean()){
                    ghidra.app.script.GhidraScriptUtil.acquireBundleHostReference();int tx=program.startTransaction("Initial analysis");
                    try{AutoAnalysisManager analysis=AutoAnalysisManager.getAnalysisManager(program);analysis.initializeOptions();analysis.reAnalyzeAll(null);
                        analysis.startAnalysis(MONITOR);ghidra.program.util.GhidraProgramUtilities.markProgramAnalyzed(program);}
                    finally{program.endTransaction(tx,true);ghidra.app.script.GhidraScriptUtil.releaseBundleHostReference();}
                }
                // The project owns its repository connection and ends it on close: it stays open until the move.
                project=new Manager().createProject(new ProjectLocator(temp.toAbsolutePath().toString(),"import"),repository,false);
                DomainFolder folder=project.getProjectData().getRootFolder();
                for(String part:folderPath.split("/"))if(!part.isEmpty())folder=folder.getFolder(part)!=null?folder.getFolder(part):folder.createFolder(part);
                try{created=folder.createFile(stage,program,MONITOR);}
                catch(Exception refused){sweepStages(repository,folderPath,prefix,refused);throw refused;}
            }finally{if(loaded!=null)loaded.release(consumer);}
            // Released first: Ghidra keeps an open file checked out.
            try{created.addToVersionControl("insight import "+text(q,"name"),false,MONITOR);}
            catch(Exception refused){sweepStages(repository,folderPath,prefix,refused);throw refused;}
            try{repository.moveItem(folderPath,folderPath,stage,name);}
            catch(Exception lost){
                var winner=repository.getItem(folderPath,name);if(winner==null)throw lost;
                repository.deleteItem(folderPath,stage,-1);
                return Map.of("state","exists","version",winner.getVersion());
            }
            // addToVersionControl created version 1, which the move keeps.
            return Map.of("state","published","version",1);
        }finally{if(project!=null)project.close();repository.disconnect();}
    }
    /**
     * Native check-in of the copy's checkout, keeping it checked out. The program may be open in a worker (`inUse`): Ghidra
     * then moves the open, saved program onto the new version itself. An open program cannot take a fresh checkout, so a
     * lost check-in found there answers `reopen` and the caller repeats the check-in with the program closed.
     */
    static Map<String,Object> checkin(Project project,RepositoryAdapter repository,DomainFile file,String path,String comment,boolean inUse)throws Exception {
        merged.remove();
        var server=file.getCheckoutStatus();long id=server.getCheckoutId();int latest=file.getLatestVersion();
        var local=localItem(project,path);
        if(!file.modifiedSinceCheckout())return Map.of("state","unchanged","version",local.getCheckoutVersion());
        // An open program keeps counting its changes from the old base.
        if(inUse&&local.getCheckoutVersion()<server.getCheckoutVersion())return reopen("previous-publication");
        int base=local.getCheckoutVersion(),localState=local.getLocalCheckoutVersion(),localBase=base;
        // The server advances this checkout's record when it creates the version, before replying.
        var lost=localBase<server.getCheckoutVersion()?lostCheckin(file,localBase,repository.getUser().getName(),id):null;
        String marker=checkinMarker(id,local.getCurrentVersion());
        if(lost!=null&&lost.state==local.getCurrentVersion()){
            phase("previousPublication",Map.of("version",lost.version,"baseVersion",localBase));
            // The server holds this exact content as version `lost`: take a fresh checkout of the latest version instead of publishing it again.
            undoCheckout(project,file,path);checkout(project,repository,file(project,path),path);
            return versionResult("published",lost.version,lost.whole?null:
                "An earlier merge published this version and its answer was lost, with any notes it had. Versions published in between are merged into it: check your edits.");
        }
        if(lost!=null){
            if(!lost.whole)throw lostEdits(lost.version);
            // Edited after that version: Ghidra publishes the copy on top of it, unless a merge would be needed.
            rebase(project,local,id,lost.version,lost.state);localBase=lost.version;
        }
        // Ghidra Server runs one check-in of an item at a time; another agent's check-in in progress is waited out.
        phase("checkin",Map.of("baseVersion",localBase,"latestVersion",latest));
        int waits=0;long waited=0;TaskMonitor monitor=checkinMonitor();boolean done=false;
        try{
            noMerge.set(lost!=null);
            for(int pause=100;;pause=Math.min(pause*2,2000)){
                try{file.checkin(new DefaultCheckinHandler(comment+"\n"+marker,true,false),monitor);done=true;break;}
                catch(ghidra.util.exception.FileInUseException busy){
                    if(!String.valueOf(busy.getMessage()).startsWith("Another checkin is in progress"))throw busy;
                    if(waits++==0)phase("waiting",Map.of());
                    long started=System.nanoTime();
                    try{Thread.sleep(pause);}finally{waited+=System.nanoTime()-started;}
                }
                catch(Throwable failure){
                    for(Throwable cause=failure;lost!=null&&cause!=null;cause=cause.getCause())if(cause instanceof LostEdits)throw lostEdits(lost.version);
                    var unresolved=conflict(failure);if(unresolved==null)throw failure;
                    return conflictResult(unresolved);
                }
            }
        }finally{
            noMerge.remove();
            if(lost!=null&&!done)rebase(project,local,id,base,localState);
            if(waits>0)phase("retrySummary",Map.of("busyRetries",waits,"durationMs",waited/1_000_000));
        }
        if(localItem(project,path).getCheckoutVersion()==localBase)return conflictResult(CANCELLED);
        // Ghidra creates no version when the merged copy equals the latest one: its changes were already published, or
        // Ghidra's merge does not carry them. The version number does not tell: another client's check-in raises it too.
        int published=file.getCheckoutStatus().getCheckoutVersion();var merge=merged.get();
        boolean created=merge==null?published>latest:merge.changed();
        return versionResult(created?"published":"unchanged",published,created?null:nothingLeft(published));
    }
    /** Native Update of the copy's checkout to the latest version; an open, saved program is moved onto it by Ghidra. */
    static Map<String,Object> update(Project project,RepositoryAdapter repository,DomainFile file,String path,boolean inUse)throws Exception {
        // The version is asked from the server: the open project learns of a new one a moment later than its publisher.
        int base=localItem(project,path).getCheckoutVersion();var latest=repository.getItem(parent(path),leaf(path));
        if(latest==null)throw new Refusal("not_found","Program "+path+" does not exist in repository "+repository.getName());
        if(base>=latest.getVersion())return Map.of("state","current","version",base);
        if(file.modifiedSinceCheckout()){
            var local=localItem(project,path);var server=file.getCheckoutStatus();
            if(inUse&&base<server.getCheckoutVersion())return reopen("previous-publication");
            var lost=base<server.getCheckoutVersion()?lostCheckin(file,base,repository.getUser().getName(),server.getCheckoutId()):null;
            if(lost!=null&&lost.state==local.getCurrentVersion()){
                undoCheckout(project,file,path);checkout(project,repository,file(project,path),path);
                return versionResult("updated",localItem(project,path).getCheckoutVersion(),"An earlier merge published version "+lost.version+" of this copy and its answer was lost.");
            }
            if(lost!=null&&lost.whole&&lost.version==latest.getVersion())throw new Refusal("modified","An earlier merge of this copy published version "+lost.version+" and its answer was lost; the copy was edited after it. Run merge: it publishes these edits on top of that version");
            if(lost!=null)throw lostEdits(lost.version);
        }
        if(file.getLatestVersion()<latest.getVersion()){project.getProjectData().refresh(true);file=file(project,path);}
        dropFailedMerge(project,file);merged.remove();boolean edited=file.modifiedSinceCheckout();
        try{file.merge(false,MONITOR);}
        catch(Throwable failure){
            var unresolved=conflict(failure);if(unresolved==null)throw failure;
            return conflictResult(unresolved);
        }
        int now=localItem(project,path).getCheckoutVersion();
        if(now==base)return conflictResult(CANCELLED);
        return versionResult("updated",now,edited&&!file.modifiedSinceCheckout()?nothingLeft(now):null);
    }
    private static final InsightWcMerge.Unresolved CANCELLED=new InsightWcMerge.Unresolved("the merge was cancelled in Ghidra's window");
    private static String nothingLeft(int version){
        return "This copy had local changes, but nothing of them is left to publish after the merge with version "+version+
            ". Either the same changes were already published, or Ghidra's merge does not carry them: check your edits and make missing ones again.";
    }
    /**
     * What only this copy holds besides its checkout, which release would delete: context scripts, and the project's
     * private files (server files are not in it) other than the checked-out program and the keep files Ghidra makes of
     * it on Update (`<name>.keep`, `<name>.keep.<n>`). A program saved with Save As, or the program left as a private file
     * after its server checkout was ended, is such a file. A read error refuses the release.
     */
    static List<String> localFiles(Project project,Path root,String path,boolean checkedOut)throws IOException {
        var found=scripts(root);
        var keep=java.util.regex.Pattern.compile(java.util.regex.Pattern.quote(path+".keep")+"(\\.[1-9][0-9]*)?");
        localFiles(((DefaultProjectData)project.getProjectData()).getPrivateFileSystem(),"/",found,item->checkedOut&&item.equals(path)||keep.matcher(item).matches());
        return found;
    }
    static void localFiles(ghidra.framework.store.FileSystem fs,String folder,List<String> found,java.util.function.Predicate<String> checkout)throws IOException {
        String prefix=folder.equals("/")?"/":folder+"/";
        for(String name:fs.getItemNames(folder))if(!checkout.test(prefix+name))found.add(prefix+name);
        for(String name:fs.getFolderNames(folder))localFiles(fs,prefix+name,found,checkout);
    }
    /** The copy's context scripts (`<root>/ghidra_scripts`). */
    static List<String> scripts(Path root)throws IOException {
        var found=new ArrayList<String>();
        try(var scripts=Files.list(root.resolve("ghidra_scripts"))){scripts.forEach(p->found.add("ghidra_scripts/"+p.getFileName()));}
        catch(NoSuchFileException absent){/* no context scripts */}
        return found;
    }
    static Refusal holdsLocalFiles(List<String> local){
        return new Refusal("modified","The working copy holds files that are not on the server ("+String.join(", ",local)+"); move them, or release with force");
    }
    static Map<String,Object> copy(JsonObject q,String operation)throws Exception {
        String path=text(q,"programPath");ProjectLocator locator=locator(q);boolean present=locator.getMarkerFile().exists();
        if(operation.equals("status")&&!present){
            RepositoryAdapter repository=repository(q);try{return status(repository,null,path);}finally{repository.disconnect();}
        }
        if(operation.equals("release")&&!present){
            // No project is left; end what an interrupted checkout or release may have left on the server. Context scripts
            // in the directory stop an unforced release like in a full copy; a preview (gc --dry-run) changes nothing.
            if(!q.get("force").getAsBoolean()){var local=scripts(Path.of(text(q,"root")));if(!local.isEmpty())throw holdsLocalFiles(local);}
            if(q.has("preview")&&q.get("preview").getAsBoolean())return Map.of("state","releasable","modified",false);
            RepositoryAdapter repository=repository(q);
            try{if(repository.getItem(parent(path),leaf(path))!=null)endStrayCheckouts(repository,locator,path,-1);return Map.of("state","released","modified",false);}
            finally{repository.disconnect();}
        }
        if(!present&&!operation.equals("checkout")&&!operation.equals("discard"))throw new Refusal("not_found","The working copy has no checkout yet");
        RepositoryAdapter repository=null;Project project=null;
        try{
            if(!present){repository=repository(q);Files.createDirectories(Path.of(text(q,"root")));project=new Manager().createProject(locator,repository,false);}
            else{
                try{project=open(locator);}
                catch(Refusal busy){
                    // A running worker holds the project; its checkout state is still readable without the lock.
                    if(!busy.code.equals("busy")||!operation.equals("status"))throw busy;
                    repository=repository(q);var data=new DefaultProjectData(locator,false,false);
                    try{return status(repository,data.getFile(path),path);}finally{data.close();}
                }
                // The copy's own connection serves the operation; a second one only re-binds the copy to a new address.
                repository=boundRepository(project,q);
                if(repository==null){repository=repository(q);project=bind(project,repository);}
            }
            DomainFile file=file(project,path);
            if(file==null)throw new Refusal("not_found","Program "+path+" does not exist in repository "+repository.getName());
            if(operation.equals("status"))return status(repository,file,path);
            if(operation.equals("release")){
                // `preview` answers what this release would do (gc --dry-run) and changes nothing.
                boolean force=q.get("force").getAsBoolean(),preview=q.has("preview")&&q.get("preview").getAsBoolean();
                if(!force){
                    var local=localFiles(project,Path.of(text(q,"root")),path,file.isCheckedOut());
                    if(!local.isEmpty())throw holdsLocalFiles(local);
                }
                boolean modified=false;
                if(file.isCheckedOut()){
                    modified=file.modifiedSinceCheckout()||file.canRecover();
                    if(modified&&!force)
                        throw new Refusal("modified","The working copy has unpublished changes; publish or discard them, or release with force");
                    if(!preview)undoCheckout(project,file,path);
                }else if(!preview)endStrayCheckouts(repository,locator,path,-1);
                return Map.of("state",preview?"releasable":"released","modified",modified);
            }
            if(operation.equals("adopt")){
                // A pooled copy for another session (#201): only a clean checkout, then Ghidra's Update of it, which takes
                // only the buffers changed since its version. What only this copy holds stays with its session.
                if(!file.isCheckedOut())throw new Refusal("invalid","The working copy has no checkout");
                var local=localFiles(project,Path.of(text(q,"root")),path,true);if(!local.isEmpty())throw holdsLocalFiles(local);
                if(file.modifiedSinceCheckout()||file.canRecover())throw new Refusal("modified","The working copy has unpublished changes");
                var updated=update(project,repository,file,path,false);
                if(updated.get("state").equals("conflict"))throw new Refusal("invalid","Ghidra could not update the working copy");
                return status(repository,file,path);
            }
            if(operation.equals("discard")&&file.isCheckedOut()){undoCheckout(project,file,path);file=file(project,path);}
            if(!file.isCheckedOut()){
                if(file.isHijacked())throw new Refusal("invalid","The working copy holds a private file at "+path+"; it is kept");
                file=checkout(project,repository,file,path);
            }
            recover(file);
            if(operation.equals("checkin"))return checkin(project,repository,file,path,text(q,"comment"),false);
            if(operation.equals("update"))return update(project,repository,file,path,false);
            require(operation.equals("checkout")||operation.equals("discard"),"Unknown operation "+operation);
            return status(repository,file,path);
        }finally{
            if(project!=null)try{project.close();}catch(RuntimeException closed){/* closed while re-binding */}
            if(repository!=null)repository.disconnect();
        }
    }
    static Map<String,Object> handle(JsonObject q)throws Exception {
        String operation=text(q,"operation");
        if(operation.equals("exists"))return exists(q);
        if(operation.equals("import"))return importPublish(q);
        return copy(q,operation);
    }
    public static void main(String[] args){
        PrintStream out=new PrintStream(new java.io.FileOutputStream(java.io.FileDescriptor.out),true,StandardCharsets.UTF_8);System.setOut(System.err);
        Object result;int code=0;
        try{
            JsonObject q=JsonParser.parseString(new String(System.in.readAllBytes(),StandardCharsets.UTF_8)).getAsJsonObject();
            initialize();result=handle(q);
        }catch(Refusal refusal){result=Map.of("error",refusal.code,"message",refusal.getMessage());}
        catch(Throwable failure){failure.printStackTrace(System.err);code=1;
            result=Map.of("error","failed","message",failure.getClass().getSimpleName()+": "+Objects.toString(failure.getMessage(),""));}
        out.println("INSIGHT_WC "+GSON.toJson(result));out.flush();
        System.exit(code);
    }
}

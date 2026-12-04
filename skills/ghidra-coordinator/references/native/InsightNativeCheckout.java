import insight.nativecheckout.InsightSnapshotFields;
import insight.nativecheckout.InsightSnapshotInspect;
import com.google.gson.*;
import com.xebyte.headless.GhidraServerManager;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.*;
import ghidra.framework.client.RepositoryAdapter;
import ghidra.framework.model.*;
import ghidra.framework.project.DefaultProjectManager;
import ghidra.framework.data.*;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Program;
import ghidra.util.task.TaskMonitor;
import insight.nativecheckout.HeadlessProgramMergeManager;
import db.InsightNativeFingerprint;
import java.nio.file.*;
import java.nio.channels.FileChannel;
import java.util.*;

/** Service-only native lifecycle. Native checkouts and their native change sets are never synthesized. */
public final class InsightNativeCheckout {
    static final TaskMonitor MONITOR=TaskMonitor.DUMMY;
    static final Object CONSUMER=new Object();
    static boolean permitMerge=true;
    /** Set when a request leaves this JVM in a doubtful state (an Error or a failed cleanup): a service then exits. */
    static volatile boolean poisoned;
    static class Projects extends DefaultProjectManager {Projects(){super();}}
    static final class HeadChanged extends RuntimeException {HeadChanged(){super("Shared head changed before native check-in");}}
    static class Factory extends ghidra.program.database.GhidraProgramMultiUserMergeManagerFactory {
        @Override protected DomainObjectMergeManager doGetMergeManager(DomainObject result,DomainObject mine,DomainObject original,DomainObject latest){
            // Check-in must commit the already journaled candidate. A server race aborts, never silently changes that candidate.
            if(!permitMerge)throw new HeadChanged();
            return new HeadlessProgramMergeManager((Program)result,(Program)mine,(Program)original,(Program)latest,
                ((ProgramDB)latest).getChanges(),((ProgramDB)mine).getChanges());
        }
    }
    static void require(boolean value,String reason){if(!value)throw new IllegalStateException(reason);}
    /**
     * Ghidra keeps one server adapter per host and port for the whole JVM, and every project opened through it adds a
     * listener that reconnects with it. In a long-lived service those listeners accumulate across requests until a
     * reconnect storm leaves the adapter disconnected for good. Each request therefore starts from a fresh adapter.
     */
    static void freshServerAdapter(){
        String host=System.getenv("GHIDRA_SERVER_HOST"),port=System.getenv("GHIDRA_SERVER_PORT");
        if(host!=null&&port!=null)try{ghidra.framework.client.ClientUtil.clearRepositoryAdapter(host,Integer.parseInt(port));}catch(RuntimeException ignored){/* The connect below reports it. */}
    }
    /** A lost server connection or a stale remote object: this JVM's server state is doubtful, so it serves no further request. */
    static boolean connectionLost(Throwable failure){
        for(Throwable t=failure;t!=null;t=t.getCause())
            if(t instanceof ghidra.framework.client.NotConnectedException||t instanceof java.rmi.RemoteException)return true;
        return false;
    }
    static String text(JsonObject q,String name){return q.get(name).getAsString();}
    static final Gson GSON=new GsonBuilder().serializeNulls().create();
    static void write(Path path,Object value)throws Exception {
        Path temporary=path.resolveSibling(path.getFileName()+".new-"+UUID.randomUUID());
        try(var channel=FileChannel.open(temporary,StandardOpenOption.CREATE_NEW,StandardOpenOption.WRITE)){
            var bytes=java.nio.ByteBuffer.wrap(GSON.toJson(value).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            while(bytes.hasRemaining())channel.write(bytes);channel.force(true);
        }
        Files.move(temporary,path,StandardCopyOption.ATOMIC_MOVE,StandardCopyOption.REPLACE_EXISTING);
        if(!System.getProperty("os.name").startsWith("Windows"))try(var channel=FileChannel.open(path.getParent(),StandardOpenOption.READ)){channel.force(true);}
    }
    /** Set before the first operation-journal write of the current request; after it, no refusal is "not sent". */
    private static boolean intentStarted;
    static void intent(Path journal,Object value)throws Exception {intentStarted=true;write(journal,value);}
    static void source(Program p,JsonObject owner){
        require(p.getExecutableSHA256().equals(text(owner,"sourceSha")),"Native source identity changed");
        if(!p.getOptions("Insight").getString("Publication Engine","").equals("native-checkout-v1"))throw new InsightNativeMigration.Required();
    }
    /** The program is this target's native model; no bytes are read. */
    static void identified(DomainFile file,JsonObject owner)throws Exception {
        Program p=(Program)file.getDomainObject(CONSUMER,false,false,MONITOR);
        try{source(p,owner);}finally{p.release(CONSUMER);}
    }
    /** The saved state of a local file as Ghidra identifies it; the database is not read. */
    static Map<String,Object> saved(DomainFile file,JsonObject owner)throws Exception {
        Program p=(Program)file.getDomainObject(CONSUMER,false,false,MONITOR);
        try{source(p,owner);return Map.of("fingerprint",InsightNativeFingerprint.saved(p),"modified",file.isCheckedOut()&&file.modifiedSinceCheckout(),"version",file.getVersion(),"fileId",file.getFileID(),
            "language",p.getLanguageID().toString(),"compiler",p.getCompilerSpec().getCompilerSpecID().toString(),"imageBase",p.getImageBase().toString());}
        finally{p.release(CONSUMER);}
    }
    /** Every file with local bytes, at any depth; unmodified server items have none. */
    static void local(DomainFolder folder,Set<String> names){
        for(DomainFile f:folder.getFiles())if(!f.isVersioned()||f.isCheckedOut()||f.isHijacked()||f.canRecover())names.add(f.getPathname().substring(1));
        for(DomainFolder child:folder.getFolders())if(child.isLinked())names.add(child.getPathname().substring(1)+"/");else local(child,names);
    }
    /** Ghidra's save counter of the local file: a later save of a file that survived its release is seen without reading it. */
    static long localVersion(DomainFile file)throws Exception {
        Program p=(Program)file.getDomainObject(CONSUMER,false,false,MONITOR);
        try{return InsightNativeFingerprint.localVersion(p);}finally{p.release(CONSUMER);}
    }
    static boolean sameRelease(JsonObject receipt,JsonObject q){
        // The checkout, its base version and its file identify a release. Receipts of earlier builds also recorded
        // fingerprints, which name nothing comparable any more and are not consulted.
        if(!Objects.equals(receipt.get("checkoutId"),q.get("checkoutId"))||!Objects.equals(receipt.get("version"),q.get("verifiedVersion")))return false;
        return !receipt.has("fileId")||Objects.equals(receipt.get("fileId"),q.get("fileId"));
    }
    /** A new intent can prove the local file left between server termination and native undo's local deletion. */
    static boolean survivingRelease(JsonObject receipt,JsonObject q,String fileId,long localVersion){
        // The intent was recorded only after Ghidra reported this checkout unmodified and without recovery data. The
        // file left behind is that one only while it was not saved again.
        return receipt.has("fileId")&&receipt.has("localVersion")&&Objects.equals(receipt.get("state"),new JsonPrimitive("release_intent"))&&sameRelease(receipt,q)&&
            fileId.equals(text(receipt,"fileId"))&&localVersion>=0&&receipt.get("localVersion").getAsLong()==localVersion;
    }
    static boolean backupName(String program,String name){
        String keep=program+".keep";
        return name.equals(keep)||name.startsWith(keep+".")&&name.substring(keep.length()+1).matches("[1-9][0-9]*");
    }
    /** Include occupied server names too: undoCheckout chooses a name absent from both filesystems. */
    static Map<String,String> backupInventory(Project project,String program){
        Map<String,String> files=new TreeMap<>();
        for(DomainFile file:project.getProjectData().getRootFolder().getFiles())if(backupName(program,file.getName()))files.put(file.getName(),file.getFileID());
        return files;
    }
    static String createdBackup(String program,JsonObject before,JsonObject after){
        require(before!=null&&after!=null,"Native backup creation inventory is missing");
        for(var entry:before.entrySet())require(backupName(program,entry.getKey())&&entry.getValue().equals(after.get(entry.getKey())),"Pre-existing native backup identity changed");
        var added=new TreeSet<>(after.keySet());added.removeAll(before.keySet());
        require(added.size()==1&&backupName(program,added.first()),"Native backup creation is ambiguous");
        JsonElement id=after.get(added.first());require(id!=null&&id.isJsonPrimitive()&&id.getAsJsonPrimitive().isString()&&!id.getAsString().isEmpty(),"Native backup identity is missing");
        return added.first();
    }
    static boolean backupMatches(JsonObject journal,String name,Map<String,Object> saved){try{
        JsonObject files=journal.getAsJsonObject("result").getAsJsonObject("disposableBackups");
        if(files==null||!files.has(name))return false;
        JsonElement proof=files.get(name);
        if(proof.isJsonPrimitive()){
            // Older proofs were recorded only for a before-image-equal backup (not saveAs-created Update copies).
            return name.endsWith(".keep")&&proof.equals(journal.getAsJsonObject("before").get("fingerprint"))&&saved.get("fingerprint").equals(proof.getAsString());
        }
        if(!proof.isJsonObject())return false;
        JsonObject created=proof.getAsJsonObject();
        if(!saved.get("fileId").equals(text(created,"fileId"))||!saved.get("fingerprint").equals(text(created,"fingerprint"))||
            !journal.get("backupExpected").getAsBoolean())return false;
        if(created.get("schema").getAsInt()==2||created.get("schema").getAsInt()==3){
            String program=text(journal.getAsJsonObject("request").getAsJsonObject("owner"),"path").substring(1);
            return text(journal.getAsJsonObject("request"),"operation").equals("discard")&&
                name.equals(createdBackup(program,journal.getAsJsonObject("backupFilesBefore"),journal.getAsJsonObject("backupFilesAfter")))&&
                journal.getAsJsonObject("backupFilesAfter").get(name).equals(created.get("fileId"))&&
                name.equals(text(journal.getAsJsonObject("result"),"retainedKeepFile"))&&
                (created.get("schema").getAsInt()==3||created.get("fingerprint").equals(journal.getAsJsonObject("before").get("fingerprint")));
        }
        boolean newFile=journal.has("backupAbsent")&&(journal.get("backupAbsent").getAsBoolean()||journal.has("backupBeforeFileId")&&!journal.get("backupBeforeFileId").isJsonNull()&&
            !journal.get("backupBeforeFileId").equals(created.get("fileId")));
        return name.endsWith(".keep")&&newFile&&created.get("schema").getAsInt()==1;
    }catch(RuntimeException unproved){return false;}}
    static boolean ownedBackupJournal(String filename,JsonObject journal,JsonObject q,JsonObject owner){try{
        JsonObject request=journal.getAsJsonObject("request"),result=journal.getAsJsonObject("result");
        return request!=null&&result!=null&&owner.equals(request.getAsJsonObject("owner"))&&Objects.equals(request.get("root"),q.get("root"))&&
            Objects.equals(request.get("fileId"),q.get("fileId"))&&text(request,"request").matches("q_[a-f0-9-]{36}")&&
            filename.equals(text(request,"request")+"-"+text(request,"operation")+".json")&&
            (text(request,"operation").equals("update")&&text(result,"state").equals("updated")||text(request,"operation").equals("discard")&&text(result,"state").equals("discarded"))&&
            result.get("baseVersion").getAsInt()<=q.get("verifiedVersion").getAsInt();
    }catch(RuntimeException unproved){return false;}}
    /** A completed discard replaces one checkout in this same project. Incomplete intents never extend the chain. */
    static Set<Long> backupCheckouts(List<JsonObject> journals,JsonObject q){
        Set<Long> ids=new HashSet<>();ids.add(q.get("checkoutId").getAsLong());boolean changed;
        do{changed=false;for(JsonObject journal:journals)try{
            JsonObject request=journal.getAsJsonObject("request"),result=journal.getAsJsonObject("result"),saved=result.getAsJsonObject("saved");
            if(text(request,"operation").equals("discard")&&text(result,"state").equals("discarded")&&ids.contains(result.get("checkoutId").getAsLong())&&
                result.get("modified").getAsBoolean()==false&&Objects.equals(request.get("checkoutId"),journal.get("checkoutId"))&&
                !Objects.equals(request.get("checkoutId"),result.get("checkoutId"))&&request.get("checkoutId").getAsLong()>=0&&
                Objects.equals(saved.get("fileId"),q.get("fileId"))&&Objects.equals(saved.get("version"),result.get("baseVersion"))&&
                text(saved,"fingerprint").matches("[a-f0-9]{64}")&&
                result.get("baseVersion").getAsInt()>=journal.get("baseVersion").getAsInt())changed|=ids.add(request.get("checkoutId").getAsLong());
        }catch(RuntimeException unproved){/* A partial receipt cannot connect checkouts. */}}while(changed);
        return ids;
    }
    /** Only an expected backup newly created by a completed owned native operation, still at its recorded bytes, is disposable. */
    static Map<String,String> backups(Project project,Path operations,JsonObject q,JsonObject owner)throws Exception {
        String name=text(owner,"path").substring(1);Map<String,String> proved=new TreeMap<>();List<JsonObject> journals=new ArrayList<>();
        try(var paths=Files.list(operations)){
            for(Path path:paths.filter(p->p.getFileName().toString().matches("q_[a-f0-9-]{36}-(update|discard)\\.json")).sorted().toList()){
                JsonObject journal=JsonParser.parseString(Files.readString(path)).getAsJsonObject();
                if(ownedBackupJournal(path.getFileName().toString(),journal,q,owner))journals.add(journal);
            }
        }
        Set<Long> checkouts=backupCheckouts(journals,q);
        for(JsonObject journal:journals){
            JsonObject result=journal.getAsJsonObject("result"),files=result.getAsJsonObject("disposableBackups");
            if(files==null||!checkouts.contains(result.get("checkoutId").getAsLong()))continue;
            for(String keep:files.keySet()){
                if(!backupName(name,keep))continue;
                DomainFile backup=project.getProjectData().getFile("/"+keep);
                if(backup==null||backup.isVersioned()||backup.canRecover()||backup.isCheckedOut()||backup.isHijacked())continue;
                try{Map<String,Object> current=saved(backup,owner);if(backupMatches(journal,keep,current))proved.put(keep,current.get("fingerprint").toString());}
                catch(Exception unproved){/* Unreadable or foreign bytes remain private. */}
            }
        }
        return proved;
    }
    /** Update's createKeepFile deletes an existing .keep. Prove that exact file disposable before entering native merge. */
    static boolean replaceableBackup(Project project,Path operations,JsonObject q,JsonObject owner,int base,Map<String,Object> intent){
        JsonObject proof=q.deepCopy();proof.addProperty("verifiedVersion",base);
        try{
            String keep=text(owner,"path").substring(1)+".keep";
            DomainFile backup=project.getProjectData().getFile("/"+keep);
            if(backup==null||!Objects.equals(backup.getFileID(),intent.get("backupBeforeFileId")))return false;
            String fingerprint=backups(project,operations,proof,owner).get(keep);
            if(fingerprint==null)return false;
            intent.put("backupReplacementProof",Map.of("name",keep,"fileId",intent.get("backupBeforeFileId"),"fingerprint",fingerprint));
            return true;
        }catch(Exception unproved){return false;}
    }
    static Map<String,String> releaseFiles(Project project,Path operations,JsonObject q,JsonObject owner,boolean localProgram)throws Exception {
        var files=new TreeSet<String>();local(project.getProjectData().getRootFolder(),files);
        Map<String,String> backups=backups(project,operations,q,owner);var allowed=new TreeSet<>(backups.keySet());
        if(localProgram)allowed.add(text(owner,"path").substring(1));
        require(files.equals(allowed),"Unpublished native project files must be retained");return backups;
    }
    static boolean released(Path root,JsonObject q)throws Exception {
        Path path=root.resolve("released.json");if(!Files.exists(path))return false;
        var released=JsonParser.parseString(Files.readString(path)).getAsJsonObject();
        return text(released,"state").equals("released")&&sameRelease(released,q);
    }
    static void deleteReleased(Path root,ProjectLocator locator)throws Exception {
        for(Path target:List.of(locator.getProjectDir().toPath(),locator.getMarkerFile().toPath())){
            if(!Files.exists(target,LinkOption.NOFOLLOW_LINKS))continue;
            require(!Files.isSymbolicLink(target)&&target.toRealPath().getParent().equals(root),"Native deletion escaped owned project");
            // Validate the whole tree first: a Windows junction is a directory whose children live elsewhere.
            List<Path> entries=new ArrayList<>();
            Files.walkFileTree(target,new SimpleFileVisitor<Path>(){
                FileVisitResult visit(Path path,java.nio.file.attribute.BasicFileAttributes at){require(!at.isSymbolicLink()&&!at.isOther(),"Native deletion met a link");entries.add(path);return FileVisitResult.CONTINUE;}
                @Override public FileVisitResult preVisitDirectory(Path path,java.nio.file.attribute.BasicFileAttributes at)throws java.io.IOException{require(path.toRealPath().startsWith(root),"Native deletion escaped owned project");return visit(path,at);}
                @Override public FileVisitResult visitFile(Path path,java.nio.file.attribute.BasicFileAttributes at){return visit(path,at);}
            });
            Collections.reverse(entries);for(Path entry:entries)Files.delete(entry);
        }
        require(!locator.getMarkerFile().exists()&&!locator.getProjectDir().exists(),"Native project remains");
    }
    static void history(RepositoryAdapter repository,String path,Map<String,Object> out)throws Exception {
        String name=path.substring(1);
        out.put("versions",Arrays.stream(repository.getVersions("/",name)).map(v->Map.of("version",v.getVersion(),"comment",Objects.toString(v.getComment(),""))).toList());
        out.put("checkouts",Arrays.stream(repository.getCheckouts("/",name)).map(c->Map.of("id",c.getCheckoutId(),"version",c.getCheckoutVersion(),"user",c.getUser())).toList());
        out.put("checkinActive",repository.isCheckinActive("/",name));
    }
    /** Ends exactly one server checkout whose own project no longer exists; its private work cannot be recovered. */
    static Map<String,Object> abandon(RepositoryAdapter repository,JsonObject q,JsonObject owner)throws Exception {
        Path root=Path.of(text(q,"root"));String name=text(owner,"path").substring(1);long id=q.get("checkoutId").getAsLong();
        require(root.isAbsolute()&&!Files.exists(root,LinkOption.NOFOLLOW_LINKS),"Native project still exists");
        require(root.getParent().getFileName().toString().equals(text(owner,"context")),"Malformed native binding");
        var item=repository.getItem("/",name);require(item!=null&&item.getFileID().equals(text(q,"fileId")),"Native file ID changed");
        require(!repository.isCheckinActive("/",name),"A native check-in is active");
        String owned="/"+text(owner,"context")+"/"+root.getFileName()+"/view";boolean present=false;
        // Everything is proved before the only effect.
        for(var checkout:repository.getCheckouts("/",name)){
            boolean project=Objects.toString(checkout.getProjectPath(),"").replace('\\','/').endsWith(owned);
            require(project==(checkout.getCheckoutId()==id),"Server checkout belongs to another project");
            if(!project)continue;
            require(checkout.getUser().equals(System.getenv("GHIDRA_SERVER_USER"))&&checkout.getCheckoutType()==ghidra.framework.store.CheckoutType.NORMAL&&
                checkout.getCheckoutVersion()==q.get("baseVersion").getAsInt(),"Server checkout differs from its receipt");
            present=true;
        }
        if(q.get("check").getAsBoolean())return Map.of("state","endable");
        require(!Files.exists(root,LinkOption.NOFOLLOW_LINKS),"Native project still exists");
        if(present)repository.terminateCheckout("/",name,id,false);
        for(var checkout:repository.getCheckouts("/",name))require(checkout.getCheckoutId()!=id,"Owned checkout remains");
        return Map.of("state","abandoned","terminated",present);
    }
    /** One-shot helper: one request file, one JSON result line, then exit. */
    public static void main(String[] args){
        var output=System.out;System.setOut(System.err);Map<String,Object> result;
        try{require(args.length==1,"Owned request required");initialize();result=handle(Path.of(args[0]));}
        catch(Throwable failure){failure.printStackTrace(System.err);result=unknown(failure);}
        output.println(GSON.toJson(result));System.exit(0);
    }
    private static boolean registered;
    /** Ghidra and the stock multi-user merge factory are initialized once per JVM (helper or long-lived service). */
    static synchronized void initialize()throws Exception {
        if(!Application.isInitialized())Application.initializeApplication(new GhidraApplicationLayout(),new HeadlessGhidraApplicationConfiguration());
        if(!registered){
            Class.forName("ghidra.program.database.ProgramMultiUserMergeManagerFactory");
            PluggableServiceRegistry.registerPluggableService(ghidra.program.database.ProgramMultiUserMergeManagerFactory.class,new Factory());registered=true;
        }
    }
    static Map<String,Object> unknown(Throwable failure){
        return Map.of("state","unknown","diagnostic",failure.getClass().getSimpleName(),"reason",Objects.toString(failure.getMessage(),failure.toString()),"code",failure instanceof InsightNativeMigration.Required?"migration":"unknown");
    }
    /** One native checkout operation. Per-request state is reset, so a long-lived service handles requests independently. */
    static Map<String,Object> handle(Path requestFile){
        Project project=null;GhidraServerManager server=null;freshServerAdapter();
        // The journal of an Update or check-in is written right before Ghidra is called. A refusal before this call began
        // writing it, while the journal was positively absent when the request started, called nothing: "not sent".
        boolean preCall=false;intentStarted=false;
        Map<String,Object> out=new LinkedHashMap<>();
        permitMerge=true;HeadlessProgramMergeManager.invocations=0;HeadlessProgramMergeManager.phases.clear();
        try {
            JsonObject q=JsonParser.parseString(Files.readString(requestFile)).getAsJsonObject();
            boolean abandoning=text(q,"operation").equals("abandon");
            Path root=abandoning?Path.of(text(q,"root")):Path.of(text(q,"root")).toRealPath();
            JsonObject owner=abandoning?q.getAsJsonObject("owner"):JsonParser.parseString(Files.readString(root.resolve("native-owner.json"))).getAsJsonObject();
            require(owner.equals(q.getAsJsonObject("owner")),"Native owner receipt changed");
            require(text(owner,"protocol").equals("native-checkout-v1")&&text(owner,"path").equals("/"+text(owner,"target")+".bin"),"Malformed native binding");
            String operation=text(q,"operation"),path=text(owner,"path"),name=path.substring(1);
            if(!abandoning&&(operation.equals("update")||operation.equals("checkin"))&&q.has("request")&&text(q,"request").matches("q_[a-f0-9-]{36}"))
                preCall=Files.notExists(root.resolve("operations").resolve(text(q,"request")+"-"+operation+".json"),LinkOption.NOFOLLOW_LINKS);
            // The bridge's connect() reports a failure as a response, not an exception: a refused connection retires the JVM too.
            server=new GhidraServerManager();server.connect();if(!server.isConnected())poisoned=true;require(server.isConnected(),"Native repository disconnected");
            RepositoryAdapter repository=server.server().getRepository(text(owner,"repository"));repository.connect();
            require(repository.getUser().hasWritePermission()&&repository.getUser().getName().equals(System.getenv("GHIDRA_SERVER_USER")),"Publisher authority required");
            if(abandoning){
                out.putAll(abandon(repository,q,owner));repository.disconnect();server.disconnect();server=null;return out;
            }
            ProjectLocator locator=new ProjectLocator(root.toString(),"view");Projects manager=new Projects();
            // After a proved release the project is never reopened: an interrupted deletion can leave it unreadable.
            if((operation.equals("release")||operation.equals("drop"))&&released(root,q)){
                require(Arrays.stream(repository.getCheckouts("/",name)).noneMatch(c->c.getCheckoutId()==q.get("checkoutId").getAsLong()),"Owned checkout remains");
                if(operation.equals("drop"))deleteReleased(root,locator);
                repository.disconnect();server.disconnect();server=null;return new LinkedHashMap<>(Map.of("state",operation.equals("drop")?"dropped":"released"));
            }
            if(operation.equals("create")&&!locator.getMarkerFile().exists())project=manager.createProject(locator,repository,false);
            else project=manager.openProject(locator,false,false);
            require(locator.getProjectDir().toPath().toRealPath().getParent().equals(root),"Native project moved outside owned storage");
            var bound=project.getProjectData().getRepository();
            // The binding is compared first: a reconnect synchronizes the project with whatever repository it names.
            require(bound!=null&&bound.getName().equals(repository.getName())&&bound.getServerInfo().equals(repository.getServerInfo()),"Saved native repository binding changed");
            // A saved project's connection can be inactive under load; it reconnects once to its own, verified repository.
            if(!bound.isConnected())try{bound.connect();}catch(Exception reconnect){reconnect.printStackTrace(System.err);}
            // One observation decides both: Ghidra's event thread can disconnect the adapter between two checks.
            if(!bound.isConnected()){poisoned=true;throw new IllegalStateException("Saved native repository is not connected");}
            DomainFile file=project.getProjectData().getFile(path);require(file!=null,"Native file missing");
            if(operation.equals("create")&&!file.isCheckedOut()){
                String projectPath=ghidra.framework.store.ItemCheckoutStatus.getProjectPath(locator.toString(),false);
                require(Arrays.stream(repository.getCheckouts("/",name)).noneMatch(c->projectPath.equals(c.getProjectPath())),"Uncertain checkout creation must be reconciled");
                identified(file,owner);require(file.checkout(false,MONITOR),"Native checkout denied");
            }
            require(!file.isCheckedOutExclusive(),"Ordinary native checkout required");
            if(q.has("fileId"))require(file.getFileID().equals(text(q,"fileId")),"Native file ID changed");
            if(q.has("checkoutId")&&file.isCheckedOut())require(file.getCheckoutStatus().getCheckoutId()==q.get("checkoutId").getAsLong(),"Native checkout owner changed");
            Path operations=root.resolve("operations");Files.createDirectories(operations);
            // Opening a file for writing discards Ghidra's recovery snapshot of unsaved changes. A file that has one is
            // reported as it is and never opened: that work is kept for its owner to recover.
            if(operation.equals("unsaved")){
                // Ghidra's own open applies the recovery data or deletes it; this helper reads and writes none of it.
                // Everything is checked before the only effect.
                require(file.isCheckedOut()&&file.getCheckoutStatus().getCheckoutVersion()==q.get("baseVersion").getAsInt(),"Native checkout differs from its receipt");
                boolean keep=q.get("keep").getAsBoolean(),present=file.canRecover();
                if(present){
                    ProgramDB p=(ProgramDB)file.getDomainObject(CONSUMER,false,keep,MONITOR);
                    if(keep)try{p.save("insight recovered unsaved changes",MONITOR);}
                    catch(Throwable failure){
                        // Closing a restored program that was not saved makes Ghidra delete its recovery data. The process
                        // ends as an interrupted session does instead: the data stays and the command can be repeated.
                        failure.printStackTrace(System.err);System.err.flush();Runtime.getRuntime().halt(70);
                    }
                    p.release(CONSUMER);
                    require(!file.canRecover(),"Ghidra kept the recovery data");
                }
                out.put("state",!present?"absent":keep?"recovered":"discarded");
            }
            if(file.canRecover()){
                require(operation.equals("status"),"Unsaved changes of an interrupted session can be recovered; keep them with `ghidra changes recover-unsaved` or drop them with `ghidra changes discard-unsaved` before this operation");
                out.put("recoverable",true);out.put("modified",file.isCheckedOut()&&file.modifiedSinceCheckout());out.put("fileId",file.getFileID());out.put("checkedOut",file.isCheckedOut());
                var local=new TreeSet<String>();local(project.getProjectData().getRootFolder(),local);out.put("projectFiles",local);
                if(file.isCheckedOut()){out.put("checkoutId",file.getCheckoutStatus().getCheckoutId());out.put("baseVersion",file.getCheckoutStatus().getCheckoutVersion());}
                history(repository,path,out);out.put("state","ready");project.close();project=null;repository.disconnect();server.disconnect();server=null;return out;
            }
            if(operation.equals("update")||operation.equals("checkin")||operation.equals("discard")){
                String request=text(q,"request");require(request.matches("q_[a-f0-9-]{36}"),"Native request identity required");
                Path journal=operations.resolve(request+"-"+operation+".json");
                if(Files.exists(journal)){
                    JsonObject prior=JsonParser.parseString(Files.readString(journal)).getAsJsonObject();
                    require(prior.getAsJsonObject("request").equals(q),"Native request changed");
                    require(prior.has("result"),"Native outcome is unknown; do not retry");
                    out=new Gson().fromJson(prior.get("result"),LinkedHashMap.class);
                }else{
                    require(file.isCheckedOut(),"Native checkout missing");
                    var before=saved(file,owner);long checkout=file.getCheckoutStatus().getCheckoutId();int base=file.getCheckoutStatus().getCheckoutVersion(),head=file.getLatestVersion();
                    Map<String,Object> intent=new LinkedHashMap<>();intent.put("request",q);intent.put("before",before);intent.put("checkoutId",checkout);intent.put("baseVersion",base);intent.put("headVersion",head);
                    DomainFile priorKeep=project.getProjectData().getFile(path+".keep");boolean keepAbsent=priorKeep==null;
                    String priorKeepId=keepAbsent?null:priorKeep.getFileID();
                    boolean backupExpected=file.modifiedSinceCheckout()&&(operation.equals("discard")||operation.equals("update")&&head>base);
                    intent.put("backupAbsent",keepAbsent);intent.put("backupBeforeFileId",priorKeepId);intent.put("backupExpected",backupExpected);
                    if(operation.equals("discard")){
                        var backupsBefore=backupInventory(project,name);intent.put("backupFilesBefore",backupsBefore);
                        intent(journal,intent);
                        file.undoCheckout(backupExpected);
                        out.put("state","discarded");out.put("retainedKeepFile","");
                        if(backupExpected){
                            var backupsAfter=backupInventory(project,name);intent.put("backupFilesAfter",backupsAfter);
                            String keep=createdBackup(name,GSON.toJsonTree(backupsBefore).getAsJsonObject(),GSON.toJsonTree(backupsAfter).getAsJsonObject());
                            DomainFile created=project.getProjectData().getFile("/"+keep);
                            require(created!=null&&!created.isVersioned()&&!created.canRecover()&&!created.isCheckedOut()&&!created.isHijacked(),"Native discard backup is not private");
                            var actual=saved(created,owner);
                            // Ghidra's undoCheckout made this copy; it is identified as it stands now, so a later edit of it is noticed.
                            require(Objects.equals(actual.get("fileId"),backupsAfter.get(keep)),"Native discard backup differs from the created file");
                            out.put("retainedKeepFile",keep);out.put("disposableBackups",Map.of(keep,Map.of("schema",3,"fileId",actual.get("fileId"),"fingerprint",actual.get("fingerprint"))));
                        }
                        file=project.getProjectData().getFile(path);require(file.checkout(false,MONITOR),"Native checkout after discard was refused");
                    }else if(operation.equals("update")){
                        intent(journal,intent);
                        // Only dirty incoming Update can replace .keep. A refusal is a completed pre-call outcome,
                        // carried by the existing conflict/recovery path; incomplete/legacy intents remain unknown.
                        if(backupExpected&&!keepAbsent&&!replaceableBackup(project,operations,q,owner,base,intent)){
                            require(file.getCheckoutStatus().getCheckoutId()==checkout&&file.getCheckoutStatus().getCheckoutVersion()==base,"Backup refusal did not preserve local state");
                            out.put("state","conflict");out.put("conflict","Existing native backup is not proved disposable; retain and inspect this project before Update");
                            var refusal=new LinkedHashMap<String,Object>(Map.of("schema",1,"operation","update","invoked",false,"reason","protected_existing_backup"));
                            refusal.put("fileId",priorKeepId);out.put("preCallRefusal",refusal);
                        }else{
                            if(intent.containsKey("backupReplacementProof"))intent(journal,intent);
                            try{if(head>base)file.merge(false,MONITOR);
                                require(file.getCheckoutStatus().getCheckoutId()==checkout&&file.getCheckoutStatus().getCheckoutVersion()>=head,"Native Update did not establish the requested ancestry");
                                out.put("state","updated");}
                            catch(HeadlessProgramMergeManager.UnresolvedNativeConflict conflict){
                                require(file.getCheckoutStatus().getCheckoutId()==checkout&&file.getCheckoutStatus().getCheckoutVersion()==base,"Native conflict did not preserve local state");
                                out.put("state","conflict");out.put("conflict",conflict.getMessage());
                            }
                        }
                    }else{
                        if(head!=base||head!=q.get("expectedVersion").getAsInt()){
                            // A known pre-call head race is not an unknown check-in: none was issued.
                            out.put("state","conflict");out.put("conflict","Shared head changed before native check-in");
                            intent.put("result",out);intent(journal,intent);
                        }else if(!file.modifiedSinceCheckout()){
                            intent.put("marker","insight native "+request);intent(journal,intent);out.put("state","empty");
                        }else{
                            intent.put("marker","insight native "+request);intent(journal,intent);
                            permitMerge=false;
                            try{file.checkin(new DefaultCheckinHandler("insight native "+request,true,false),MONITOR);out.put("state","checked_in");}
                            catch(HeadChanged changed){
                                require(file.getCheckoutStatus().getCheckoutId()==checkout&&file.getCheckoutStatus().getCheckoutVersion()==base&&Arrays.stream(repository.getVersions("/",name)).noneMatch(v->("insight native "+request).equals(v.getComment())),"Check-in outcome is unknown");
                                out.put("state","conflict");out.put("conflict",changed.getMessage());
                            }finally{permitMerge=true;}
                        }
                    }
                    out.put("saved",saved(file,owner));out.put("checkoutId",file.getCheckoutStatus().getCheckoutId());out.put("baseVersion",file.getCheckoutStatus().getCheckoutVersion());
                    out.put("modified",file.modifiedSinceCheckout());out.put("nativeMergeInvocations",HeadlessProgramMergeManager.invocations);out.put("nativePhases",HeadlessProgramMergeManager.phases);
                    if(backupExpected&&out.get("state").equals("updated")){
                        DomainFile keep=project.getProjectData().getFile(path+".keep");
                        // Ghidra's dirty Update uses createFile/saveAs, assigning the copy a new DB ID inside the fingerprinted bytes.
                        if(keep!=null&&(keepAbsent||priorKeepId!=null&&!priorKeepId.equals(keep.getFileID()))&&!keep.isVersioned()&&!keep.canRecover()&&!keep.isCheckedOut()&&!keep.isHijacked())try{
                            var actual=saved(keep,owner);out.put("disposableBackups",Map.of(name+".keep",Map.of("schema",1,"fileId",actual.get("fileId"),"fingerprint",actual.get("fingerprint"))));
                        }
                        catch(Exception unproved){/* An unreadable backup remains private; it cannot invalidate native completion. */}
                    }
                    intent.put("result",out);intent(journal,intent);
                }
            }else if(operation.equals("release")){
                Path releaseFile=root.resolve("released.json");
                Map<String,Object> release=new LinkedHashMap<>(Map.of("checkoutId",q.get("checkoutId").getAsLong(),"version",q.get("verifiedVersion").getAsInt(),
                    "fileId",text(q,"fileId")));
                if(file.isCheckedOut()){
                    // Ghidra's own answer decides: a checkout it reports modified, or with recoverable changes, holds work.
                    require(file.getCheckoutStatus().getCheckoutVersion()==q.get("verifiedVersion").getAsInt()&&!file.canRecover()&&!file.modifiedSinceCheckout(),"Unpublished native work must be retained");
                    release.put("disposableBackups",releaseFiles(project,operations,q,owner,true));release.put("localVersion",localVersion(file));
                    release.put("state","release_intent");write(releaseFile,release);file.undoCheckout(false);
                }else{
                    var prior=JsonParser.parseString(Files.readString(releaseFile)).getAsJsonObject();
                    require(text(prior,"state").equals("release_intent")&&sameRelease(prior,q),"Release intent changed");
                    boolean surviving=file.isHijacked();
                    if(surviving)require(!file.canRecover()&&survivingRelease(prior,q,file.getFileID(),localVersion(file)),"Unproved surviving native file must be retained");
                    release.put("disposableBackups",releaseFiles(project,operations,q,owner,surviving));
                }
                require(Arrays.stream(repository.getCheckouts("/",name)).noneMatch(c->c.getCheckoutId()==q.get("checkoutId").getAsLong()),"Owned checkout remains");
                release.put("state","released");write(releaseFile,release);out.put("state","released");
                project.close();project=null;repository.disconnect();server.disconnect();server=null;return out;
            }else if(operation.equals("drop")){
                require(false,"Verified release receipt differs");
            }else if(operation.equals("prune-backups")){
                // A checkout kept after its verified publication: Update/discard backups proved by this checkout's own
                // journals hold no unpublished work. Anything else, including the program, is retained.
                require(file.isCheckedOut()&&file.getCheckoutStatus().getCheckoutVersion()==q.get("verifiedVersion").getAsInt()&&!file.modifiedSinceCheckout()&&!file.canRecover(),
                    "Backup pruning requires the verified unchanged checkout");
                List<String> pruned=new ArrayList<>();
                for(var entry:backups(project,operations,q,owner).entrySet()){
                    DomainFile backup=project.getProjectData().getFile("/"+entry.getKey());
                    if(backup!=null&&!backup.isVersioned()&&!backup.isCheckedOut()&&saved(backup,owner).get("fingerprint").equals(entry.getValue())){backup.delete();pruned.add(entry.getKey());}
                }
                out.put("state","pruned");out.put("pruned",pruned);
            }else if(operation.equals("inspect")||operation.equals("fields")||operation.equals("export")){
                require(saved(file,owner).get("fingerprint").equals(text(q,"fingerprint")),"Saved native view changed");
                ProgramDB p=(ProgramDB)file.getDomainObject(CONSUMER,false,false,MONITOR);
                try{
                    if(operation.equals("export")){
                        Path target=Path.of(text(q,"output"));require(target.getParent().toRealPath().startsWith(root)&&!Files.exists(target),"Native export escaped owned storage");
                        p.saveToPackedFile(target.toFile(),MONITOR);
                    }else out.put("value",operation.equals("fields")?InsightSnapshotFields.inspect(p,q.getAsJsonArray("selectors")):InsightSnapshotInspect.inspect(p,q.getAsJsonObject("parameters")));
                }
                finally{p.release(CONSUMER);}
            }else require(operation.equals("create")||operation.equals("status")||operation.equals("unsaved"),"Unknown native operation");
            if(project!=null){
                if(!out.containsKey("saved"))out.put("saved",saved(file,owner));
                out.put("modified",file.modifiedSinceCheckout());out.put("fileId",file.getFileID());out.put("checkedOut",file.isCheckedOut());
                out.put("recoverable",file.canRecover());
                var local=new TreeSet<String>();local(project.getProjectData().getRootFolder(),local);out.put("projectFiles",local);
                if(file.isCheckedOut()){out.put("checkoutId",file.getCheckoutStatus().getCheckoutId());out.put("baseVersion",file.getCheckoutStatus().getCheckoutVersion());}
            }
            history(repository,path,out);out.putIfAbsent("state","ready");out.put("guiWindows",java.awt.Window.getWindows().length);
            require(java.awt.Window.getWindows().length==0,"Unexpected GUI window");
            if(project!=null){project.close();project=null;}repository.disconnect();server.disconnect();server=null;
            return out;
        }catch(Throwable failure){failure.printStackTrace(System.err);
            if(failure instanceof Error||connectionLost(failure))poisoned=true;
            try{if(project!=null)project.close();}catch(Throwable cleanup){poisoned=true;}
            try{if(server!=null)server.disconnect();}catch(Throwable cleanup){poisoned=true;}
            if(java.awt.Window.getWindows().length>0)poisoned=true;
            // A migration requirement keeps its own diagnosis.
            if(preCall&&!intentStarted&&!(failure instanceof Error)&&!(failure instanceof InsightNativeMigration.Required)){
                var refused=new LinkedHashMap<String,Object>(unknown(failure));refused.put("code","not-sent");return refused;
            }
            return unknown(failure);}
    }
}

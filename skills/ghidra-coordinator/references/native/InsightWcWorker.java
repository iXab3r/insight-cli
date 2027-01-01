import com.google.gson.*;
import com.xebyte.core.NamingPolicy;
import com.xebyte.headless.GhidraMCPHeadlessServer;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
import ghidra.framework.client.RepositoryAdapter;
import ghidra.util.exception.FileInUseException;
import ghidra.framework.GhidraApplicationConfiguration;
import ghidra.framework.main.FrontEndTool;
import ghidra.framework.model.*;
import ghidra.framework.project.DefaultProjectManager;
import ghidra.program.model.listing.Program;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import javax.swing.SwingUtilities;

/**
 * A worker on one working copy (#161): the GhidraMCP bridge on a loopback port, no token.
 * stdin carries the worker's lifetime: `stop` or end of input saves changed programs into the working copy
 * and exits, so a worker never outlives its owner. stdout carries one `INSIGHT_WC_READY <json>` line.
 * Other stdin lines are requests `{"operation":"checkin"|"update",host,port,repository[,comment]}`, answered in order by one
 * `INSIGHT_WC_REPLY <json>` line each: native check-in and Update run on the open program, which Ghidra moves onto the
 * new version itself; a headless worker then opens it again if that version holds edits of others. `{"state":"reopen"}` means this worker cannot (another repository address,
 * a lost check-in, an open transaction): the owner stops it and repeats the request through InsightWcOps.
 * A request with a `cancelKey` is cancelled by a `{"cancel":key}` line (#220): its monitor reports cancelled.
 * Args: <request json> with root, programPath, bridgePort and mode.
 */
public final class InsightWcWorker {
    static Object field(Object owner,String name)throws Exception {var f=owner.getClass().getDeclaredField(name);f.setAccessible(true);return f.get(owner);}
    /**
     * The copy's program, with Ghidra recovery data of an interrupted session applied, in the project the bridge serves.
     * The worker needs no server: the copy keeps the address it is bound to, and a check-in or Update on another address
     * answers `reopen`, so the owner re-binds through InsightWcOps.
     */
    static DomainFile recovered(Project project,String path)throws Exception {
        DomainFile file=InsightWcOps.file(project,path);
        if(file==null||!file.isCheckedOut())throw new InsightWcOps.Refusal("not_found","The working copy has no checkout");
        InsightWcOps.recover(file);return file;
    }
    /** Opens the bridge's program again (headless worker). */
    interface Reopen{void run(DomainFile file)throws Exception;}
    static Reopen reopen;
    /** One check-in or Update of the open program; the owner saved it first. */
    static Map<String,Object> operate(Project project,String path,JsonObject q)throws Exception {
        // Unsaved edits of the open program (a status read; needs no server).
        if(InsightWcOps.text(q,"operation").equals("changed")){DomainFile open=InsightWcOps.file(project,path);return Map.of("changed",open!=null&&open.isChanged());}
        // Saving the open program into the working copy (#198); needs no server.
        if(InsightWcOps.text(q,"operation").equals("save")){
            Object consumer=new Object();Program program=(Program)InsightWcOps.file(project,path).getOpenedDomainObject(consumer);
            if(program==null)return Map.of("saved",false);
            try{InsightWcOps.save(program,"insight save");return Map.of("saved",true);}finally{program.release(consumer);}
        }
        // Auto Version Tracking into the open program (#195), saved into the working copy; needs no server.
        if(InsightWcOps.text(q,"operation").equals("track")){
            Object consumer=new Object();Program program=(Program)InsightWcOps.file(project,path).getDomainObject(consumer,false,false,InsightWcOps.MONITOR);
            try(AutoCloseable release=()->program.release(consumer)){
                return InsightVersionTracking.apply(program,InsightWcOps.text(q,"source"),InsightWcOps.text(q,"root"),q);
            }
        }
        // The findings of an earlier build into this raw import (#224), saved into the working copy; needs no server.
        if(InsightWcOps.text(q,"operation").equals("derive")){
            Object consumer=new Object();Program program=(Program)InsightWcOps.file(project,path).getDomainObject(consumer,false,false,InsightWcOps.MONITOR);
            try{return InsightDerive.run(program,q);}finally{program.release(consumer);}
        }
        // Auto-analysis of the program or selected ranges (#213), saved into the working copy; needs no server.
        if(InsightWcOps.text(q,"operation").equals("analyze")){
            Object consumer=new Object();Program program=(Program)InsightWcOps.file(project,path).getDomainObject(consumer,false,false,InsightWcOps.MONITOR);
            try{return InsightAnalyzeRanges.analyze(program,q);}finally{program.release(consumer);}
        }
        // An agent's script without the bridge's time limit (#213); edits stay in the open program.
        if(InsightWcOps.text(q,"operation").equals("script")){
            Object consumer=new Object();Program program=(Program)InsightWcOps.file(project,path).getDomainObject(consumer,false,false,InsightWcOps.MONITOR);
            try{return InsightRunScript.run(project,program,q);}finally{program.release(consumer);}
        }
        InsightWcOps.initialize();
        RepositoryAdapter repository=project.getProjectData().getRepository();
        if(repository==null)throw new InsightWcOps.Refusal("invalid","The working copy is not a shared project");
        ServerInfo bound=repository.getServerInfo();
        // A new address needs a re-bind, which reopens the project: the owner does that with the program closed.
        if(!bound.getServerName().equalsIgnoreCase(InsightWcOps.text(q,"host"))||bound.getPortNumber()!=q.get("port").getAsInt()
            ||!repository.getName().equals(InsightWcOps.text(q,"repository")))return InsightWcOps.reopen("repository-rebind");
        try{if(!repository.isConnected())repository.connect();}
        catch(IOException unreachable){throw new InsightWcOps.Refusal("unavailable","Ghidra Server "+bound+" is not reachable");}
        if(!repository.isConnected())throw new InsightWcOps.Refusal("unavailable","Ghidra Server "+bound+" is not reachable");
        DomainFile file=InsightWcOps.file(project,path);
        if(file==null||!file.isCheckedOut())throw new InsightWcOps.Refusal("not_found","The working copy has no checkout");
        // Unsaved changes would be left out of the check-in; with an open transaction Ghidra refuses to move the open program.
        if(file.isChanged())return InsightWcOps.reopen("unsaved-changes");
        try{
            int before=InsightWcOps.localItem(project,path).getCheckoutVersion();
            var result=switch(InsightWcOps.text(q,"operation")){
                case "checkin"->InsightWcOps.checkin(project,repository,file,path,InsightWcOps.text(q,"comment"),true);
                case "update"->InsightWcOps.update(project,repository,file,path,true);
                default->throw new InsightWcOps.Refusal("invalid","Unknown worker operation");
            };
            // With other versions taken in, Ghidra moves the open program onto the new database but keeps some of its state
            // (the next table number, bookmark types, register values), and later edits would overwrite published tables.
            int now=InsightWcOps.localItem(project,path).getCheckoutVersion();
            boolean own="published".equals(result.get("state"))&&now==before+1;
            if(reopen==null||now==before||own)return result;
            reopen.run(InsightWcOps.file(project,path));
            result=new LinkedHashMap<>(result);result.put("reopened",true);return result;
        }catch(FileInUseException busy){return InsightWcOps.reopen("file-in-use");}
    }
    /** The running request's cancel key and flag; keys cancelled before their request started. */
    static volatile Map.Entry<String,java.util.concurrent.atomic.AtomicBoolean> running;
    static final Set<String> cancelled=java.util.concurrent.ConcurrentHashMap.newKeySet();
    static void cancel(String key){
        if(key.isEmpty())return;
        var now=running;if(now!=null&&now.getKey().equals(key))now.getValue().set(true);else cancelled.add(key);
    }
    static Map<String,Object> reply(Project project,String path,String line,PrintStream out){
        try{
            JsonObject q=JsonParser.parseString(line).getAsJsonObject();
            String key=q.has("cancelKey")?q.get("cancelKey").getAsString():"";var flag=new java.util.concurrent.atomic.AtomicBoolean();
            // Published first: a cancel arriving now finds it, one that came earlier is taken from `cancelled`.
            running=Map.entry(key,flag);if(!key.isEmpty()&&cancelled.remove(key))flag.set(true);InsightWcOps.cancel.set(flag);
            try{return InsightWcOps.traced(q,out,null,()->operate(project,path,q));}
            finally{running=null;InsightWcOps.cancel.remove();}
        }
        catch(InsightWcOps.Refusal refusal){return Map.of("error",refusal.code,"message",refusal.getMessage());}
        catch(Throwable failure){failure.printStackTrace(System.err);
            return Map.of("error","failed","message",InsightWcOps.describe(failure));}
    }
    public static void main(String[] args){
        PrintStream out=new PrintStream(new FileOutputStream(FileDescriptor.out),true,StandardCharsets.UTF_8);System.setOut(System.err);
        try{
            JsonObject q=JsonParser.parseString(args[0]).getAsJsonObject();
            String root=java.nio.file.Path.of(InsightWcOps.text(q,"root")).toAbsolutePath().toString(),path=InsightWcOps.text(q,"programPath"),port=InsightWcOps.text(q,"bridgePort");
            Map<String,Object> ready=new LinkedHashMap<>();ready.put("pid",ProcessHandle.current().pid());ready.put("port",Integer.parseInt(port));
            Runnable stop;Project[] active=new Project[1];
            if(InsightWcOps.text(q,"mode").equals("gui")){
                var configuration=new GhidraApplicationConfiguration();configuration.setShowSplashScreen(false);
                Application.initializeApplication(new GhidraApplicationLayout(),configuration);
                Project[] opened=new Project[1];
                SwingUtilities.invokeAndWait(()->{
                    try{
                        var manager=new DefaultProjectManager(){};
                        var project=manager.openProject(InsightWcOps.locator(q),false,false);opened[0]=project;
                        var frontend=new FrontEndTool(manager);
                        if(project.getToolManager().getActiveWorkspace()==null)project.getToolManager().createWorkspace("Research").setActive();
                        frontend.setActiveProject(project);
                        var options=frontend.getOptions("GhidraMCP HTTP Server");
                        options.setInt("Server Port",Integer.parseInt(port));
                        options.setBoolean("Enable UDS Transport",false);options.setBoolean("Enable TCP Transport",true);
                        options.setBoolean("Strict Naming Enforcement",false);
                        frontend.addPlugin("com.xebyte.GhidraMCPPlugin");frontend.setVisible(true);
                    }catch(Exception failure){throw new RuntimeException(failure);}
                });
                recovered(opened[0],path);
                // Before the person can merge from Ghidra's menu.
                InsightWcOps.initialize();
                // The caller opens the program in a tool through the bridge and saves through it before stopping.
                active[0]=opened[0];
                stop=()->{try{SwingUtilities.invokeAndWait(()->opened[0].close());}catch(Exception failure){failure.printStackTrace(System.err);}};
            }else{
                NamingPolicy.getInstance().setStrictNamingEnforcement(false,"insight facade");
                GhidraMCPHeadlessServer server=new GhidraMCPHeadlessServer();
                Thread bridge=new Thread(()->{
                    try{server.launch(new GhidraApplicationLayout(),new String[]{"--bind","127.0.0.1","--port",port});}
                    catch(Throwable failure){failure.printStackTrace(System.err);System.exit(1);}
                },"insight-wc-bridge");
                bridge.start();
                while(!(field(server,"programProvider")!=null&&Boolean.TRUE.equals(field(server,"running")))){
                    if(!bridge.isAlive())throw new IllegalStateException("The GhidraMCP bridge did not start");Thread.sleep(50);}
                HeadlessProgramProvider provider=(HeadlessProgramProvider)field(server,"programProvider");
                if(!provider.openProject(InsightWcOps.locator(q).getMarkerFile().getAbsolutePath()))throw new IllegalStateException("The working copy could not be opened");
                DomainFile file=recovered(provider.getProject(),path);
                // The provider's own open writes nothing, so an untouched checkout stays unmodified.
                Program program=provider.openDomainFile(file);
                active[0]=provider.getProject();
                reopen=moved->{
                    for(Program open:provider.getAllOpenPrograms())if(moved.getPathname().equals(open.getDomainFile().getPathname()))provider.closeProgram(open,false);
                    provider.openDomainFile(moved);
                };
                ready.put("program",program.getDomainFile().getPathname());
                boolean canSave=program.getDomainFile().canSave(),changeable=program.isChangeable();
                ready.put("canSave",canSave);ready.put("changeable",changeable);ready.put("readOnly",!canSave||!changeable);
                stop=()->{
                    for(Program open:provider.getAllOpenPrograms())
                        if(!open.getDomainFile().isReadOnly()&&open.getDomainFile().isInWritableProject())try{InsightWcOps.save(open,"insight worker stop");}catch(Exception failure){failure.printStackTrace(System.err);}
                    server.stop();
                };
            }
            ready.put("root",root);
            out.println("INSIGHT_WC_READY "+InsightWcOps.GSON.toJson(ready));out.flush();
            // Requests run in order on this thread; stdin is read on its own, so a cancel reaches a running request.
            var requests=new java.util.concurrent.LinkedBlockingQueue<Optional<String>>();
            Thread input=new Thread(()->{
                try(var reader=new BufferedReader(new InputStreamReader(System.in,StandardCharsets.UTF_8))){
                    for(String line;(line=reader.readLine())!=null&&!line.trim().equals("stop");){
                        if(!line.trim().startsWith("{"))continue;
                        JsonObject request;try{request=JsonParser.parseString(line).getAsJsonObject();}catch(RuntimeException malformed){requests.add(Optional.of(line));continue;}
                        if(request.has("cancel"))cancel(InsightWcOps.text(request,"cancel"));else requests.add(Optional.of(line));
                    }
                }catch(IOException closed){/* The owner is gone: stop as if asked. */}
                finally{requests.add(Optional.empty());}
            },"insight-wc-input");
            input.setDaemon(true);input.start();
            for(Optional<String> line;(line=requests.take()).isPresent();){out.println("INSIGHT_WC_REPLY "+InsightWcOps.GSON.toJson(reply(active[0],path,line.get(),out)));out.flush();}
            stop.run();
            // Leave Ghidra Server now instead of when its RMI lease of this client expires.
            try{RepositoryAdapter bound=active[0]==null?null:active[0].getProjectData().getRepository();if(bound!=null)bound.disconnect();}catch(Throwable ignored){}
            System.exit(0);
        }catch(Throwable failure){
            failure.printStackTrace(System.err);
            String code=failure instanceof InsightWcOps.Refusal refusal?refusal.code:"failed";
            out.println("INSIGHT_WC "+InsightWcOps.GSON.toJson(Map.of("error",code,"message",failure instanceof InsightWcOps.Refusal?failure.getMessage():InsightWcOps.describe(failure))));out.flush();
            System.exit(1);
        }
    }
}

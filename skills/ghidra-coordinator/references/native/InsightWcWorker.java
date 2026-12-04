import com.google.gson.*;
import com.xebyte.core.NamingPolicy;
import com.xebyte.headless.GhidraMCPHeadlessServer;
import com.xebyte.headless.HeadlessProgramProvider;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.Application;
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
 * Args: <request json> with root, programPath, port, mode and optionally host, port, repository.
 */
public final class InsightWcWorker {
    static Object field(Object owner,String name)throws Exception {var f=owner.getClass().getDeclaredField(name);f.setAccessible(true);return f.get(owner);}
    /** Re-binds the copy and applies recovery data while no one else holds it; an unreachable server is no reason to refuse local work. */
    static void prepare(JsonObject q)throws Exception {
        var locator=InsightWcOps.locator(q);
        Project project=InsightWcOps.open(locator);
        try{
            if(q.has("host"))try{var repository=InsightWcOps.repository(q);try{project=InsightWcOps.bind(project,repository);}finally{repository.disconnect();}}
            catch(InsightWcOps.Refusal unavailable){if(!unavailable.code.equals("unavailable"))throw unavailable;}
            DomainFile file=InsightWcOps.file(project,InsightWcOps.text(q,"programPath"));
            if(file==null||!file.isCheckedOut())throw new InsightWcOps.Refusal("not_found","The working copy has no checkout");
            InsightWcOps.recover(file);
        }finally{project.close();}
    }
    public static void main(String[] args){
        PrintStream out=new PrintStream(new FileOutputStream(FileDescriptor.out),true,StandardCharsets.UTF_8);System.setOut(System.err);
        try{
            JsonObject q=JsonParser.parseString(args[0]).getAsJsonObject();
            String root=java.nio.file.Path.of(InsightWcOps.text(q,"root")).toAbsolutePath().toString(),path=InsightWcOps.text(q,"programPath"),port=InsightWcOps.text(q,"bridgePort");
            Map<String,Object> ready=new LinkedHashMap<>();ready.put("pid",ProcessHandle.current().pid());ready.put("port",Integer.parseInt(port));
            Runnable stop;
            if(InsightWcOps.text(q,"mode").equals("gui")){
                var configuration=new GhidraApplicationConfiguration();configuration.setShowSplashScreen(false);
                Application.initializeApplication(new GhidraApplicationLayout(),configuration);
                prepare(q);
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
                // The caller opens the program in a tool through the bridge and saves through it before stopping.
                stop=()->{try{SwingUtilities.invokeAndWait(()->opened[0].close());}catch(Exception failure){failure.printStackTrace(System.err);}};
            }else{
                NamingPolicy.getInstance().setStrictNamingEnforcement(false,"insight facade");
                GhidraMCPHeadlessServer server=new GhidraMCPHeadlessServer();
                Thread bridge=new Thread(()->{
                    try{server.launch(new GhidraApplicationLayout(),new String[]{"--bind","127.0.0.1","--port",port});}
                    catch(Throwable failure){failure.printStackTrace(System.err);System.exit(1);}
                },"insight-wc-bridge");
                bridge.start();
                for(long deadline=System.nanoTime()+180_000_000_000L;!(field(server,"programProvider")!=null&&Boolean.TRUE.equals(field(server,"running")));Thread.sleep(50))
                    if(System.nanoTime()>deadline||!bridge.isAlive())throw new IllegalStateException("The GhidraMCP bridge did not start");
                prepare(q);
                HeadlessProgramProvider provider=(HeadlessProgramProvider)field(server,"programProvider");
                if(!provider.openProject(InsightWcOps.locator(q).getMarkerFile().getAbsolutePath()))throw new IllegalStateException("The working copy could not be opened");
                DomainFile file=InsightWcOps.file(provider.getProject(),path);
                // The provider's own open writes nothing, so an untouched checkout stays unmodified.
                Program program=provider.openDomainFile(file);
                ready.put("program",program.getDomainFile().getPathname());ready.put("readOnly",!program.getDomainFile().canSave()||!program.isChangeable());
                stop=()->{
                    for(Program open:provider.getAllOpenPrograms())
                        if(open.isChanged()&&open.getDomainFile().canSave())try{open.save("insight worker stop",InsightWcOps.MONITOR);}catch(Exception failure){failure.printStackTrace(System.err);}
                    server.stop();
                };
            }
            ready.put("root",root);
            out.println("INSIGHT_WC_READY "+InsightWcOps.GSON.toJson(ready));out.flush();
            try(var input=new BufferedReader(new InputStreamReader(System.in,StandardCharsets.UTF_8))){
                for(String line;(line=input.readLine())!=null&&!line.trim().equals("stop");){}
            }catch(IOException closed){/* The owner is gone: stop as if asked. */}
            stop.run();
            System.exit(0);
        }catch(Throwable failure){
            failure.printStackTrace(System.err);
            String code=failure instanceof InsightWcOps.Refusal refusal?refusal.code:"failed";
            out.println("INSIGHT_WC "+InsightWcOps.GSON.toJson(Map.of("error",code,"message",failure.getClass().getSimpleName()+": "+Objects.toString(failure.getMessage(),""))));out.flush();
            System.exit(1);
        }
    }
}

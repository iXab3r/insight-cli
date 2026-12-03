import com.google.gson.Gson;
import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpExchange;
import com.xebyte.core.ProgramProvider;
import com.xebyte.headless.GhidraMCPHeadlessServer;
import generic.jar.ResourceFile;
import ghidra.app.script.GhidraScript;
import ghidra.app.script.GhidraState;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;
import ghidra.util.task.ConsoleTaskMonitor;
import java.io.ByteArrayOutputStream;
import java.io.PrintStream;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.concurrent.locks.ReentrantLock;

/**
 * Runs a fixed helper script of this worker's own compiled helpers in-process.
 *
 * The pinned inline provider compiles a script's source on every call. These helpers are already compiled into
 * the worker's helper directory, so a leased worker runs the same class directly, the way the provider does: a
 * new instance per call with the program's minimum address as its location, executed through
 * GhidraScript.execute while standard output and error are captured. Nothing else is reachable here: only the
 * listed helper names, loaded from that helper directory, for an already open program.
 *
 * A request that cannot be served is refused with 409 and a reason before anything runs. The lease admits each
 * execution: a retiring worker admits none, a worker never retires while one runs, and only a few may wait.
 * Executions are serialized.
 */
final class InsightOwnedScripts {
  private static final Set<String> SCRIPTS=Set.of("InsightNativeView","InsightResearchQueries","InsightCodeReferences","InsightSdkScript",
    "InsightEmulation","InsightApplyDocumentation","InsightInlineScript","InsightArchivePayloads");
  private static final int MAX_REQUEST_BYTES=8*1024*1024,MAX_CAPTURED_BYTES=64*1024;
  private static final ReentrantLock EXECUTION=new ReentrantLock(true);
  private static volatile GhidraMCPHeadlessServer server;
  private InsightOwnedScripts(){}

  static void bind(GhidraMCPHeadlessServer headless){server=headless;}
  private static Path helpers()throws Exception{return Path.of(InsightOwnedScripts.class.getProtectionDomain().getCodeSource().getLocation().toURI());}
  private static ProgramProvider programs()throws Exception{
    GhidraMCPHeadlessServer current=server;if(current==null)return null;
    var field=GhidraMCPHeadlessServer.class.getDeclaredField("programProvider");field.setAccessible(true);
    return (ProgramProvider)field.get(current);
  }
  private static void reply(HttpExchange exchange,int status,Map<String,Object> value)throws java.io.IOException{
    byte[] bytes=new Gson().toJson(value).getBytes(StandardCharsets.UTF_8);
    exchange.getResponseHeaders().set("Content-Type","application/json");exchange.sendResponseHeaders(status,bytes.length);
    try(var out=exchange.getResponseBody()){out.write(bytes);}
  }
  private static Map<String,Object> refused(String reason){return Map.of("state","not_executed","reason",reason);}
  /** The deepest cause names the failure, as the inline provider reports it. */
  private static String describe(Throwable failure){
    Throwable cause=failure;for(int depth=0;depth<16&&cause.getCause()!=null&&cause.getCause()!=cause;depth++)cause=cause.getCause();
    String message=cause.getMessage();
    return cause.getClass().getSimpleName()+": "+(message==null?"":message.substring(0,Math.min(message.length(),900)));
  }
  private static final class Bounded extends ByteArrayOutputStream {
    boolean truncated;
    @Override public synchronized void write(int b){if(count<MAX_CAPTURED_BYTES)super.write(b);else truncated=true;}
    @Override public synchronized void write(byte[] b,int offset,int length){
      int kept=Math.max(0,Math.min(length,MAX_CAPTURED_BYTES-count));super.write(b,offset,kept);if(kept<length)truncated=true;
    }
    synchronized boolean truncated(){return truncated;}
  }

  /**
   * Opens the working program of this worker's project and nothing else. The bridge's own open also clears the
   * "ask to analyze" prompt and saves, which makes Ghidra report an untouched checkout as modified; a private
   * headless checkout has no prompt to suppress.
   */
  static void open(HttpExchange exchange,byte[] expected)throws java.io.IOException{
    try{
      String authorization=exchange.getRequestHeaders().getFirst("Authorization");
      if(!"POST".equals(exchange.getRequestMethod())||authorization==null||!MessageDigest.isEqual(expected,authorization.getBytes(StandardCharsets.UTF_8))){
        exchange.sendResponseHeaders(401,-1);return;
      }
      String refusal=InsightWorkerLease.admitScript();if(refusal!=null){reply(exchange,409,refused(refusal));return;}
      try{
        String path;
        try{path=JsonParser.parseString(new String(exchange.getRequestBody().readNBytes(8192),StandardCharsets.UTF_8)).getAsJsonObject().get("path").getAsString();}
        catch(RuntimeException malformed){exchange.sendResponseHeaders(400,-1);return;}
        EXECUTION.lock();
        try{
          ProgramProvider provider=programs();
          if(!(provider instanceof com.xebyte.core.ProjectProgramProvider project)||project.getProject()==null){reply(exchange,409,refused("provider"));return;}
          ghidra.framework.model.DomainFile file=project.getProject().getProjectData().getFile(path);
          if(file==null){reply(exchange,409,refused("program"));return;}
          Map<String,Object> result=new LinkedHashMap<>();
          // Opening for writing discards Ghidra's recovery snapshot of an interrupted session; such a file is not opened.
          if(file.canRecover()){result.put("success",false);result.put("recoverable",true);result.put("error","Unsaved changes of an interrupted session can be recovered");reply(exchange,200,result);return;}
          try{
            Program program=project.openDomainFile(file);
            result.put("success",true);result.put("path",program.getDomainFile().getPathname());result.put("name",program.getName());
            result.put("read_only",!program.getDomainFile().canSave()||!program.isChangeable());
          }catch(Exception failure){result.put("success",false);result.put("error",describe(failure));}
          reply(exchange,200,result);
        }catch(Exception unavailable){reply(exchange,409,refused("unavailable"));}
        finally{EXECUTION.unlock();}
      }finally{InsightWorkerLease.finishScript();}
    }finally{exchange.close();}
  }
  static void handle(HttpExchange exchange,byte[] expected)throws java.io.IOException{
    try{
      String authorization=exchange.getRequestHeaders().getFirst("Authorization");
      if(!"POST".equals(exchange.getRequestMethod())||authorization==null||!MessageDigest.isEqual(expected,authorization.getBytes(StandardCharsets.UTF_8))){
        exchange.sendResponseHeaders(401,-1);return;
      }
      // From admission to release the worker cannot retire or park; a retiring or parked worker admits nothing.
      // Admission precedes the body, so only admitted requests hold a listener thread while they are read.
      String refusal=InsightWorkerLease.admitScript();if(refusal!=null){reply(exchange,409,refused(refusal));return;}
      try{
        byte[] body=exchange.getRequestBody().readNBytes(MAX_REQUEST_BYTES+1);
        JsonObject q;String name,path,caller,text;
        try{
          if(body.length>MAX_REQUEST_BYTES)throw new IllegalArgumentException();
          q=JsonParser.parseString(new String(body,StandardCharsets.UTF_8)).getAsJsonObject();
          name=q.get("script").getAsString();path=q.get("program").getAsString();caller=q.get("helpers").getAsString();
          text=q.has("args")?q.get("args").getAsString().trim():"";
        }catch(RuntimeException malformed){exchange.sendResponseHeaders(400,-1);return;}
        EXECUTION.lock();
        try{
          // Everything up to execute() is a refusal: nothing ran.
          GhidraScript script;GhidraState state;
          try{
            // The caller's helper sources must be the ones these classes were compiled from.
            Path directory=helpers();String compiled=Files.readString(directory.resolve("helper-sources")).trim();
            if(!compiled.matches("[a-f0-9]{64}")||!compiled.equals(caller)){reply(exchange,409,refused("helpers"));return;}
            if(!SCRIPTS.contains(name)){reply(exchange,409,refused("script"));return;}
            ProgramProvider provider=programs();if(provider==null){reply(exchange,409,refused("provider"));return;}
            Program selected=null;int matches=0;
            for(Program p:provider.getAllOpenPrograms())if(p!=null&&!p.isClosed()&&p.getDomainFile()!=null&&path.equals(p.getDomainFile().getPathname())){if(selected!=p)matches++;selected=p;}
            if(matches!=1){reply(exchange,409,refused("program"));return;}
            // Resolved without initialization until its origin is proved to be this helper directory.
            Class<?> type=Class.forName(name,false,InsightOwnedScripts.class.getClassLoader());
            if(!GhidraScript.class.isAssignableFrom(type)||!Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI()).equals(directory)){reply(exchange,409,refused("script"));return;}
            script=(GhidraScript)type.getDeclaredConstructor().newInstance();
            script.setSourceFile(new ResourceFile(directory.resolve(name+".java").toFile()));
            script.setScriptArgs(text.isEmpty()?new String[0]:text.split("\\s+"));
            var start=selected.getMinAddress();
            state=new GhidraState(null,provider.getProject(),selected,start==null?null:new ProgramLocation(selected,start),null,null);
          }catch(Exception|LinkageError unavailable){reply(exchange,409,refused("unavailable"));return;}
          StringWriter console=new StringWriter();PrintWriter writer=new PrintWriter(console,true);
          Bounded captured=new Bounded();PrintStream originalOut=System.out,originalErr=System.err;
          Map<String,Object> result=new LinkedHashMap<>();
          try{
            PrintStream capture=new PrintStream(captured,true,StandardCharsets.UTF_8);System.setOut(capture);System.setErr(capture);
            script.execute(state,new ConsoleTaskMonitor(),writer);result.put("success",true);
          }catch(Exception failure){result.put("success",false);result.put("error",describe(failure));}
          // An Error is not a script failure: the caller sees a failed request whose effect is unknown.
          catch(Throwable fatal){reply(exchange,500,Map.of("error",describe(fatal)));return;}
          finally{System.setOut(originalOut);System.setErr(originalErr);}
          writer.flush();
          String output=console.toString(),process=captured.toString(StandardCharsets.UTF_8)+(captured.truncated()?"\n[process output truncated]":"");
          result.put("console_output",process.isEmpty()?output:output+"\n--- CONSOLE OUTPUT ---\n"+process+"\n");
          reply(exchange,200,result);
        }finally{EXECUTION.unlock();}
      }finally{InsightWorkerLease.finishScript();}
    }finally{exchange.close();}
  }
}

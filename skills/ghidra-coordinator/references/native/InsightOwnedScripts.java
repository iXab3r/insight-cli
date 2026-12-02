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
import ghidra.util.task.TaskMonitor;
import java.io.PrintWriter;
import java.io.StringWriter;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.security.MessageDigest;
import java.util.LinkedHashMap;
import java.util.Map;
import java.util.Set;
import java.util.function.BooleanSupplier;

/**
 * Runs a fixed helper script of this worker's own compiled helpers in-process.
 *
 * The pinned inline provider compiles a script's source on every call. These helpers are already compiled into
 * the worker's helper directory, so a leased worker runs the same class directly, exactly as the provider would:
 * a new instance per call, executed through GhidraScript.execute. Nothing else is reachable here: only the
 * listed helper names, loaded from that helper directory, for an already open program. A request that cannot be
 * served is refused with 409 before anything runs, and the caller then uses the inline provider as before.
 */
final class InsightOwnedScripts {
  private static final Set<String> SCRIPTS=Set.of("InsightNativeView","InsightResearchQueries","InsightCodeReferences","InsightSdkScript",
    "InsightEmulation","InsightApplyDocumentation","InsightInlineScript","InsightArchivePayloads");
  private static final int MAX_REQUEST_BYTES=8*1024*1024;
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

  static void handle(HttpExchange exchange,byte[] expected,BooleanSupplier retiring)throws java.io.IOException{
    try{
      String authorization=exchange.getRequestHeaders().getFirst("Authorization");
      if(!"POST".equals(exchange.getRequestMethod())||authorization==null||!MessageDigest.isEqual(expected,authorization.getBytes(StandardCharsets.UTF_8))){
        exchange.sendResponseHeaders(401,-1);return;
      }
      byte[] body=exchange.getRequestBody().readNBytes(MAX_REQUEST_BYTES+1);
      JsonObject q;
      try{if(body.length>MAX_REQUEST_BYTES)throw new IllegalArgumentException();q=JsonParser.parseString(new String(body,StandardCharsets.UTF_8)).getAsJsonObject();}
      catch(RuntimeException malformed){exchange.sendResponseHeaders(400,-1);return;}
      // Everything up to execute() is a refusal: nothing ran, and the caller falls back to the inline provider.
      GhidraScript script;GhidraState state;String[] args;
      try{
        String name=q.get("script").getAsString(),path=q.get("program").getAsString();
        if(retiring.getAsBoolean()){reply(exchange,409,refused("retiring"));return;}
        // The caller's helper sources must be the ones this worker was started with.
        String started=System.getenv("INSIGHT_HELPER_SOURCES");Path directory=helpers();
        if(started==null||!started.matches("[a-f0-9]{64}")||!started.equals(q.get("helpers").getAsString())){reply(exchange,409,refused("helpers"));return;}
        if(!SCRIPTS.contains(name)){reply(exchange,409,refused("script"));return;}
        ProgramProvider provider=programs();if(provider==null){reply(exchange,409,refused("provider"));return;}
        Program selected=null;int matches=0;
        for(Program p:provider.getAllOpenPrograms())if(p!=null&&!p.isClosed()&&p.getDomainFile()!=null&&path.equals(p.getDomainFile().getPathname())){if(selected!=p)matches++;selected=p;}
        if(matches!=1){reply(exchange,409,refused("program"));return;}
        Class<?> type=Class.forName(name,true,InsightOwnedScripts.class.getClassLoader());
        if(!GhidraScript.class.isAssignableFrom(type)||!Path.of(type.getProtectionDomain().getCodeSource().getLocation().toURI()).equals(directory)){reply(exchange,409,refused("script"));return;}
        script=(GhidraScript)type.getDeclaredConstructor().newInstance();
        script.setSourceFile(new ResourceFile(directory.resolve(name+".java").toFile()));
        String text=q.has("args")?q.get("args").getAsString().trim():"";args=text.isEmpty()?new String[0]:text.split("\s+");
        script.setScriptArgs(args);
        state=new GhidraState(null,provider.getProject(),selected,null,null,null);
      }catch(Exception|LinkageError unavailable){reply(exchange,409,refused("unavailable"));return;}
      StringWriter console=new StringWriter();PrintWriter writer=new PrintWriter(console,true);
      Map<String,Object> result=new LinkedHashMap<>();
      try{script.execute(state,TaskMonitor.DUMMY,writer);result.put("success",true);}
      catch(Throwable failure){
        String message=failure.getMessage();
        result.put("success",false);result.put("error",failure.getClass().getSimpleName()+": "+(message==null?"":message.substring(0,Math.min(message.length(),900))));
      }
      writer.flush();result.put("console_output",console.toString());
      reply(exchange,200,result);
    }finally{exchange.close();}
  }
}

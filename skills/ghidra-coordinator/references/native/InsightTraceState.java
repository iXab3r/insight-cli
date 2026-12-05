import com.google.gson.*;
import ghidra.app.script.GhidraScript;
import ghidra.app.services.DebuggerTraceManagerService;
import ghidra.app.services.DebuggerTargetService;
import ghidra.app.services.DebuggerLogicalBreakpointService;
import ghidra.app.plugin.core.debug.utils.ProgramURLUtils;
import ghidra.trace.model.Trace;
import ghidra.framework.plugintool.PluginTool;
import java.nio.charset.StandardCharsets;
import java.util.*;
import javax.swing.SwingUtilities;
import ghidra.program.model.address.AddressSet;

/** Trace operations of the context debugger: owned-trace binding, focus, breakpoints, memory refresh and trace reads/writes. */
public class InsightTraceState extends GhidraScript {
  static String string(JsonObject p,String key){return p.get(key).getAsString();}
  static void activateAndWait(DebuggerTraceManagerService manager,ghidra.debug.api.tracemgr.DebuggerCoordinates coordinates)throws Exception{
    var pending=new java.util.concurrent.atomic.AtomicReference<java.util.concurrent.CompletableFuture<Void>>();
    Runnable activate=()->pending.set(manager.activateAndNotify(coordinates,DebuggerTraceManagerService.ActivationCause.USER));
    if(SwingUtilities.isEventDispatchThread()){
      activate.run();if(!pending.get().isDone())throw new IllegalStateException("Asynchronous trace navigation requires a background script");pending.get().join();
    }else{SwingUtilities.invokeAndWait(activate);pending.get().get(30,java.util.concurrent.TimeUnit.SECONDS);}
    if(manager.getCurrentTrace()!=coordinates.getTrace())throw new IllegalStateException("Trace selection did not settle");
  }

  static void bind(Trace trace,JsonObject p,boolean create){
    var options=trace.getOptions("Insight");String target=options.getString("Target",null),context=options.getString("Context",null);
    if(target==null&&context==null&&create){int tx=trace.startTransaction("Bind owned trace");try{
      options.setString("Target",string(p,"target"));options.setString("Context",string(p,"context"));options.setString("Trace ID","trace_"+UUID.randomUUID());
    }finally{trace.endTransaction(tx,true);}}
    else if(!string(p,"target").equals(target)||!string(p,"context").equals(context))throw new IllegalArgumentException("Trace belongs to another context");
  }
  @Override public void run()throws Exception{
    var p=JsonParser.parseString(new String(Base64.getDecoder().decode(getScriptArgs()[0]),StandardCharsets.UTF_8)).getAsJsonObject();
    var project=state.getProject();DebuggerTraceManagerService manager=null;PluginTool selected=null;
    for(PluginTool tool:project.getToolManager().getRunningTools()){
      var candidate=tool.getService(DebuggerTraceManagerService.class);
      if(candidate!=null&&(manager==null||!candidate.getOpenTraces().isEmpty())){manager=candidate;selected=tool;}
    }
    if(manager==null)throw new IllegalStateException("Debugger services unavailable");
    String operation=string(p,"operation");
    if(Set.of("write_memory","write_register","timeline","objects","object_values","schedule").contains(operation)){
      var trace=manager.getCurrentTrace();if(trace==null)throw new IllegalStateException("No selected trace");bind(trace,p,false);
      Object value=insight.InsightTraceTools.run(trace,manager,selected,p,monitor);
      String encoded=new GsonBuilder().serializeNulls().create().toJson(value);if(encoded.length()>524288)throw new IllegalArgumentException("Trace result exceeds 512 KiB");
      println("INSIGHT_TRACE_STATE "+encoded);return;
    }
    if(operation.equals("breakpoints")){
      var trace=manager.getCurrentTrace();if(trace==null)throw new IllegalStateException("No selected trace");bind(trace,p,false);
      var service=selected.getService(DebuggerLogicalBreakpointService.class);if(service==null)throw new IllegalStateException("Breakpoint service unavailable");
      List<Object> rows=new ArrayList<>();long snap=manager.getCurrentSnap();
      for(var entry:service.getBreakpoints(trace).entrySet())for(var breakpoint:entry.getValue()){
        rows.add(Map.of("address",entry.getKey().toString(),"name",breakpoint.getName(),"kinds",breakpoint.getKinds().stream().map(Enum::name).toList(),"state",breakpoint.computeState().name(),
          "trace_location_count",breakpoint.getTraceBreakpoints(trace).stream().filter(location->!location.isDeleted()&&location.isValid(snap)).count()));
      }
      println("INSIGHT_TRACE_STATE "+new Gson().toJson(Map.of("items",rows)));return;
    }
    if(operation.equals("read_memory")){
      var trace=manager.getCurrentTrace();if(trace==null)throw new IllegalStateException("No selected trace");bind(trace,p,false);
      var at=trace.getBaseAddressFactory().getAddress(string(p,"address"));int size=p.get("size").getAsInt();if(at==null||size<1||size>4096)throw new IllegalArgumentException();
      var targets=selected.getService(DebuggerTargetService.class);var target=targets==null?null:targets.getTarget(trace);
      if(target!=null&&target.isValid())target.readMemory(new AddressSet(at,at.add(size-1)),monitor);
      println("INSIGHT_TRACE_STATE "+new Gson().toJson(Map.of("state","refreshed")));return;
    }
    if(operation.equals("bind_new")){
      var trace=manager.getCurrentTrace();if(trace==null||!trace.getName().equals(string(p,"name"))||trace.getOptions("Insight").getString("Trace ID",null)!=null)throw new IllegalStateException("New launch trace was not established");
      bind(trace,p,true);var url=ProgramURLUtils.getUrlFromProgram(currentProgram);if(url==null)throw new IllegalStateException("Selected static program has no project URL");
      int tx=trace.startTransaction("Bind owned static program");try{trace.getOptions("Insight").setString("Static Program URL",url.toExternalForm());trace.getOptions("Insight").setString("Owned Context Root",string(p,"owned_root"));}finally{trace.endTransaction(tx,true);}
      println("INSIGHT_TRACE_STATE "+new Gson().toJson(Map.of("state","bound")));return;
    }
    if(!operation.equals("focus"))throw new IllegalArgumentException("Unknown trace operation");
    var thread=manager.getCurrentThread();var object=thread==null?null:thread.getObject();
    if(object==null){var candidates=manager.getCurrentTrace().getObjectManager().getAllObjects().filter(item->item.getSchema().getName().toString().equals("Process")).toList();
      if(candidates.size()!=1)throw new IllegalStateException("Debugger process selection is ambiguous");object=candidates.get(0);}
    activateAndWait(manager,manager.resolveObject(object));
    println("INSIGHT_TRACE_STATE "+new Gson().toJson(Map.of("state","focused")));
  }
}

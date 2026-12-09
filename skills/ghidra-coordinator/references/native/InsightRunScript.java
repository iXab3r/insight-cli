import com.google.gson.*;
import generic.jar.ResourceFile;
import ghidra.app.plugin.core.osgi.*;
import ghidra.app.script.*;
import ghidra.framework.model.Project;
import ghidra.program.model.listing.Program;
import ghidra.program.util.ProgramLocation;
import ghidra.util.task.TaskMonitor;
import java.io.*;
import java.nio.file.*;
import java.util.*;
import java.util.regex.Pattern;

/**
 * An agent's Ghidra script on the worker's open program, without a time limit (#213): the bridge's script endpoints
 * stop a run after at most 30 minutes, which a script over a large program can need. `path` names a resolved script
 * file; `code` is inline Java declaring one class that extends GhidraScript. Changes stay in the open program like any
 * edit; `ghidra merge` saves and publishes them.
 */
final class InsightRunScript {
    private InsightRunScript(){}
    private static final Pattern CLASS=Pattern.compile("\\bclass\\s+(\\w+)\\s+extends\\s+(?:ghidra\\.app\\.script\\.)?GhidraScript\\b");

    static Map<String,Object> run(Project project,Program program,JsonObject q)throws Exception {
        Path inline=null;ResourceFile source;
        if(q.has("code")){
            String code=q.get("code").getAsString();var declared=CLASS.matcher(code);
            if(!declared.find())throw new InsightWcOps.Refusal("invalid","Inline code must declare a class that extends GhidraScript");
            inline=Files.createTempDirectory("insight-inline-");
            Path file=inline.resolve(declared.group(1)+".java");Files.writeString(file,code);source=new ResourceFile(file.toFile());
        }else source=new ResourceFile(new File(q.get("path").getAsString()));
        String args=q.has("args")?q.get("args").getAsString().trim():"";
        StringWriter output=new StringWriter();PrintWriter writer=new PrintWriter(output,true);
        var out=new LinkedHashMap<String,Object>();long started=System.nanoTime();
        GhidraScriptUtil.acquireBundleHostReference();
        // Ghidra loads a Java script only from a registered source bundle: the script's directory (the context's
        // ghidra_scripts, an inline script's own directory) is added when the host does not know it yet.
        BundleHost host=GhidraScriptUtil.getBundleHost();ResourceFile directory=source.getParentFile();
        GhidraBundle added=null;GhidraBundle known=host.getExistingGhidraBundle(directory);
        if(known==null)added=host.add(directory,true,false);else if(!known.isEnabled())host.enable(known);
        try{
            GhidraScriptProvider provider=GhidraScriptUtil.getProvider(source);
            if(provider==null)throw new InsightWcOps.Refusal("invalid","No Ghidra script provider for "+source.getName());
            GhidraScript script=provider.getScriptInstance(source,writer);
            script.setScriptArgs(args.isEmpty()?new String[0]:args.split("\\s+"));
            GhidraState state=new GhidraState(null,project,program,new ProgramLocation(program,program.getMinAddress()),null,null);
            // The open program's edits of a script form one undoable transaction, as when a tool runs it.
            int tx=program.startTransaction("Script "+source.getName());boolean ok=false;
            try{script.execute(state,TaskMonitor.DUMMY,writer);ok=true;}
            catch(Exception|LinkageError failure){out.put("failure",InsightWcOps.describe(failure));}
            finally{program.endTransaction(tx,true);}
            out.put("success",ok);
        }finally{
            if(added!=null&&inline!=null)host.remove(added);
            GhidraScriptUtil.releaseBundleHostReference();
            if(inline!=null)try(var files=Files.walk(inline)){files.sorted(Comparator.reverseOrder()).forEach(p->p.toFile().delete());}
        }
        writer.flush();
        out.put("console_output",output.toString());
        out.put("execution_time_seconds",(System.nanoTime()-started)/1e9);
        return out;
    }
}

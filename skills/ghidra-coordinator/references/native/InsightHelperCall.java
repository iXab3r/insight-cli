import ghidra.app.script.GhidraScript;
import java.util.Arrays;

/**
 * The one script source a worker compiles (#161). The worker copies it into its private ~/ghidra_scripts when it
 * starts, so Ghidra compiles it once per worker. Each call names a helper class of this package, already compiled
 * with the package and on the worker classpath, and runs it with this script's state, monitor and output.
 * Args: <helper class> [helper args...]
 */
public class InsightHelperCall extends GhidraScript {
    @Override public void run() throws Exception {
        String[] args=getScriptArgs();
        if(args.length<1||!args[0].matches("Insight[A-Za-z]+"))throw new IllegalArgumentException("Unsupported helper");
        GhidraScript helper=(GhidraScript)Class.forName(args[0],true,ClassLoader.getSystemClassLoader()).getDeclaredConstructor().newInstance();
        helper.setScriptArgs(Arrays.copyOfRange(args,1,args.length));
        helper.execute(getState(),getControls());
    }
}

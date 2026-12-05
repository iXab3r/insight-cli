import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.script.GhidraScript;

/** Registers the analyzer options of installed (managed) analyzers on the open program; a packed program need not hold them. */
public class InsightAnalyzerOptions extends GhidraScript {
    @Override public void run() {
        AutoAnalysisManager.getAnalysisManager(currentProgram).initializeOptions();
        println("INSIGHT_ANALYZER_OPTIONS_READY");
    }
}

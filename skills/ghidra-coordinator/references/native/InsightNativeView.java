import insight.nativecheckout.InsightSnapshotFields;
import insight.nativecheckout.InsightSnapshotInspect;
import ghidra.app.script.GhidraScript;
import ghidra.program.database.ProgramDB;
import com.google.gson.*;
import java.util.*;
import db.InsightNativeFingerprint;

/** Trusted saved-view inspection in the already owned worker; no repository credentials. */
public class InsightNativeView extends GhidraScript {
    public void run()throws Exception {
        JsonObject q=JsonParser.parseString(new String(Base64.getDecoder().decode(getScriptArgs()[0]),java.nio.charset.StandardCharsets.UTF_8)).getAsJsonObject();
        if(currentProgram==null||currentProgram.isChanged())throw new IllegalStateException("Saved program required");
        String fingerprint=saved();
        if(q.has("expected")&&!fingerprint.equals(q.get("expected").getAsString()))throw new IllegalStateException("Saved native view changed");
        Object value;
        switch(q.get("operation").getAsString()) {
            case "fingerprint":value=saved(fingerprint);break;
            // One pass for a save receipt: identity plus the inspected metadata of the same exact bytes.
            case "capture":{
                Map<String,Object> receipt=new LinkedHashMap<>(saved(fingerprint));
                receipt.put("inspected",InsightSnapshotInspect.inspect((ProgramDB)currentProgram,q.getAsJsonObject("parameters")));
                value=receipt;break;
            }
            case "fields":value=InsightSnapshotFields.inspect((ProgramDB)currentProgram,q.getAsJsonArray("selectors"));break;
            case "inspect":value=InsightSnapshotInspect.inspect((ProgramDB)currentProgram,q.getAsJsonObject("parameters"));break;
            default:throw new IllegalArgumentException();
        }
        // Still unchanged and still the same saved source as at the start.
        if(!fingerprint.equals(saved()))throw new IllegalStateException("Native view changed while inspecting");
        println("INSIGHT_NATIVE:"+new GsonBuilder().serializeNulls().create().toJson(Map.of("value",value)));
    }
    /**
     * A worker started by an earlier package compiles this source against its own helper classes, which have
     * no remembered fingerprint: there every call hashes, as before.
     */
    private String saved()throws Exception{
        java.lang.reflect.Method remembered;
        try{remembered=InsightNativeFingerprint.class.getMethod("saved",ghidra.program.model.listing.Program.class);}
        catch(NoSuchMethodException earlier){return InsightNativeFingerprint.of(currentProgram);}
        try{return (String)remembered.invoke(null,currentProgram);}
        catch(java.lang.reflect.InvocationTargetException failure){if(failure.getCause() instanceof Exception cause)throw cause;throw failure;}
    }
    private Map<String,Object> saved(String fingerprint){
        var c=((ProgramDB)currentProgram).getChanges();
        return Map.of("fingerprint",fingerprint,"modified",currentProgram.getDomainFile().isCheckedOut()&&currentProgram.getDomainFile().modifiedSinceCheckout(),"version",currentProgram.getDomainFile().getVersion(),"fileId",currentProgram.getDomainFile().getFileID(),
            "dataTypeChanges",c.getDataTypeChanges(),"dataTypeAdditions",c.getDataTypeAdditions(),"symbolChanges",c.getSymbolChanges(),"symbolAdditions",c.getSymbolAdditions());
    }
}

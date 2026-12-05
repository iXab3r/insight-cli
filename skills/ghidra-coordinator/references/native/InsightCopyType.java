import ghidra.app.script.GhidraScript;
import ghidra.program.model.data.*;
import java.nio.charset.StandardCharsets;
import java.util.Base64;

/**
 * Copies a data type under a new name. The pinned bridge handler calls clone(manager), which can return the source
 * itself; copy(manager) creates an independent type. Args: <base64 source type> <base64 new name>
 */
public class InsightCopyType extends GhidraScript {
    @Override public void run() throws Exception {
        String[] args=getScriptArgs();
        String original=new String(Base64.getDecoder().decode(args[0]),StandardCharsets.UTF_8);
        String desired=new String(Base64.getDecoder().decode(args[1]),StandardCharsets.UTF_8);
        DataTypeManager manager=currentProgram.getDataTypeManager();DataType source=null;
        var types=manager.getAllDataTypes();
        while(types.hasNext()){DataType value=types.next();if(value.getName().equals(original)||value.getPathName().equals(original)){if(source!=null)throw new IllegalArgumentException("Ambiguous source type");source=value;}}
        if(source==null)throw new IllegalArgumentException("Source type not found");
        int transaction=currentProgram.startTransaction("Copy data type");boolean committed=false;
        try{DataType copied=source.copy(manager);copied.setName(desired);manager.addDataType(copied,DataTypeConflictHandler.REPLACE_HANDLER);committed=true;}
        finally{currentProgram.endTransaction(transaction,committed);}
        println("insight-copy-type:completed");
    }
}

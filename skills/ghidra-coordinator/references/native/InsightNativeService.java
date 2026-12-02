import com.google.gson.*;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.nio.file.Path;
import java.util.*;

/**
 * Long-lived trusted native service owned by one coordinator process. Ghidra is initialized once; then each
 * stdin line names one owned request file and receives one stdout line with its result, strictly in order.
 * The publisher role runs native checkout operations with publisher credentials, the reader role runs
 * independent reads with reader credentials; agent code never runs here. Each request keeps the one-shot
 * helper's semantics (its own server connection, journals and result shape). End of input stops the service.
 */
public final class InsightNativeService {
    public static void main(String[] args){
        var output=new PrintStream(new FileOutputStream(FileDescriptor.out),true,StandardCharsets.UTF_8);System.setOut(System.err);
        String role=args.length==1?args[0]:"";
        try{
            if(!role.equals("publisher")&&!role.equals("reader"))throw new IllegalArgumentException("Native service role required");
            if(role.equals("publisher"))InsightNativeCheckout.initialize();
            else if(!Application.isInitialized())Application.initializeApplication(new GhidraApplicationLayout(),new HeadlessGhidraApplicationConfiguration());
        }catch(Throwable failure){failure.printStackTrace(System.err);output.println("{\"state\":\"failed\"}");System.exit(1);}
        output.println("{\"state\":\"ready\",\"role\":\""+role+"\",\"pid\":"+ProcessHandle.current().pid()+"}");
        try(var input=new BufferedReader(new InputStreamReader(System.in,StandardCharsets.UTF_8))){
            for(String line;(line=input.readLine())!=null;){
                String id=null;Path request;
                try{JsonObject q=JsonParser.parseString(line).getAsJsonObject();id=q.get("id").getAsString();request=Path.of(q.get("request").getAsString());}
                catch(RuntimeException malformed){
                    // Answer with the id when one was readable, so the caller reports this request instead of waiting.
                    output.println(id==null?"{\"error\":\"malformed\"}":InsightNativeCheckout.GSON.toJson(Map.of("id",id,"result",Map.of("state","unknown","diagnostic","Malformed","reason","Malformed native service request","code","unknown"))));continue;}
                Map<String,Object> result=role.equals("publisher")?InsightNativeCheckout.handle(request):InsightNativeRead.handle(request);
                // A doubtful JVM state never serves another request: the reply announces the exit, so the caller
                // never sends a queued request here, and the next one starts a fresh service.
                boolean closing=InsightNativeCheckout.poisoned||InsightNativeRead.poisoned;
                output.println(InsightNativeCheckout.GSON.toJson(closing?Map.of("id",id,"result",result,"closing",true):Map.of("id",id,"result",result)));
                if(closing)break;
            }
        }catch(Throwable failure){failure.printStackTrace(System.err);}
        System.exit(0);
    }
}

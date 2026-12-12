import com.google.gson.*;
import java.io.*;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;

/**
 * One long-lived Ghidra JVM per native layer (#161): working-copy operations and file-level helpers run here instead
 * of a fresh JVM each. stdin carries requests, one JSON line each: `{"id":n,"kind":"op"|"helper"|"wheels",...}`;
 * every request runs on its own thread and is answered by one `INSIGHT_HOST {"id":n,...}` line, in completion order.
 * End of input (the owner stopped it or is gone) exits. The first stdout line is `INSIGHT_HOST_READY`.
 *   op      {request}         -> InsightWcOps.handle; {"value":result} or {"error":code,"message"} for a refusal
 *   helper  {main,request}    -> <main>.run(request); {"value":result}
 *   wheels  {args}            -> InsightPythonWheels.prepare(args); {"value":result}
 *   cancel  (id of a running request) -> its monitor reports cancelled (#220); no answer of its own
 * An unexpected failure answers {"error":"failed"|"invalid","message"}; "invalid" for IllegalArgumentException.
 * `"recycle":true` (after a conflict or an unexpected failure) asks the owner to retire this host: new requests go to
 * a new one, and this one exits once its running requests are done.
 */
public final class InsightNativeHost {
    static final Gson GSON=new GsonBuilder().serializeNulls().create();
    static Object helper(String main,JsonObject request)throws Exception {
        return switch(main){
            case "InsightSdkFiles"->InsightSdkFiles.run(request);
            case "InsightFunctionDatabases"->InsightFunctionDatabases.run(request);
            case "InsightVersionTracking"->InsightVersionTracking.run(request);
            default->throw new IllegalArgumentException("Unsupported native helper "+main);
        };
    }
    static Map<String,Object> answer(JsonObject q,PrintStream out){
        Map<String,Object> reply=new LinkedHashMap<>();reply.put("id",q.get("id").getAsLong());
        try{
            String kind=q.get("kind").getAsString();
            Object value=switch(kind){
                case "op"->{JsonObject req=q.getAsJsonObject("request");yield InsightWcOps.traced(req,out,q.get("id").getAsLong(),()->InsightWcOps.handle(req));}
                case "helper"->{JsonObject req=q.getAsJsonObject("request");yield InsightWcOps.traced(req,out,q.get("id").getAsLong(),()->helper(q.get("main").getAsString(),req));}
                case "wheels"->InsightPythonWheels.prepare(GSON.fromJson(q.get("args"),String[].class));
                default->throw new IllegalArgumentException("Unknown request kind "+kind);
            };
            reply.put("value",value);
            // A refused native merge can leave Ghidra objects (and their file handles) open in this JVM.
            if(value instanceof Map<?,?> map&&"conflict".equals(map.get("state")))reply.put("recycle",true);
        }catch(InsightWcOps.Refusal refusal){reply.put("error",refusal.code);reply.put("message",refusal.getMessage());}
        catch(Throwable failure){
            failure.printStackTrace(System.err);
            // An unexpected failure leaves this JVM in doubt: the owner sends new requests to a new host.
            reply.put("recycle",true);
            Throwable cause=failure;while(cause.getCause()!=null&&cause.getCause()!=cause&&!(cause instanceof IllegalArgumentException))cause=cause.getCause();
            reply.put("error",cause instanceof IllegalArgumentException?"invalid":"failed");
            reply.put("message",InsightWcOps.describe(failure));
        }
        return reply;
    }
    static final java.util.concurrent.atomic.AtomicInteger running=new java.util.concurrent.atomic.AtomicInteger();
    /** Cancel flags of running requests by id (#220). */
    static final Map<Long,java.util.concurrent.atomic.AtomicBoolean> cancels=new ConcurrentHashMap<>();
    /** Set by requests that write working copies or projects (see releaseLeftovers). */
    static final java.util.concurrent.atomic.AtomicBoolean wrote=new java.util.concurrent.atomic.AtomicBoolean();
    static final Set<String> READS=Set.of("status","exists");
    /**
     * After a save or a checkout update Ghidra starts a background "Pre-Save" copy of the database on a buffer file nobody
     * else holds (LocalManagedBufferFile.saveCompleted -> setReadOnly; PrivateDatabase.updateCheckoutCopy closes only its
     * own handle). A process per operation never noticed: exit ended it. Here it would copy the whole program for nothing
     * and keep the working copy's files open, so a following release or discard could not delete them. When no request
     * runs, every such copy belongs to a closed project: it is interrupted (Ghidra then drops its temporary file and
     * saves without one) and the unreachable buffer files are collected, which closes their handles.
     */
    static void releaseLeftovers(){
        List<Thread> copies=new ArrayList<>();
        for(Thread thread:Thread.getAllStackTraces().keySet())if("Pre-Save".equals(thread.getName())){thread.interrupt();copies.add(thread);}
        // A copy that already finished leaves no thread, only its unreachable files: collect after every write.
        if(copies.isEmpty()&&!wrote.getAndSet(false))return;
        for(Thread thread:copies)try{thread.join(10_000);}catch(InterruptedException stop){Thread.currentThread().interrupt();return;}
        // A finished thread still reaches its task and through it the buffer file: drop them before collecting.
        copies.clear();
        System.gc();
        // Collected files are closed by the JDK's cleaner thread right after the collection.
        try{Thread.sleep(50);}catch(InterruptedException stop){Thread.currentThread().interrupt();}
    }
    public static void main(String[] args){
        PrintStream out=new PrintStream(new FileOutputStream(FileDescriptor.out),true,StandardCharsets.UTF_8);System.setOut(System.err);
        try{InsightWcOps.initialize();}
        catch(Throwable failure){failure.printStackTrace(System.err);System.exit(1);}
        out.println("INSIGHT_HOST_READY");out.flush();
        ExecutorService pool=Executors.newCachedThreadPool(task->{Thread thread=new Thread(task,"insight-host");thread.setDaemon(true);return thread;});
        try(var input=new BufferedReader(new InputStreamReader(System.in,StandardCharsets.UTF_8))){
            for(String line;(line=input.readLine())!=null;){
                if(!line.trim().startsWith("{"))continue;
                JsonObject q=JsonParser.parseString(line).getAsJsonObject();
                long id=q.get("id").getAsLong();
                if(q.get("kind").getAsString().equals("cancel")){var flag=cancels.get(id);if(flag!=null)flag.set(true);continue;}
                var cancel=new java.util.concurrent.atomic.AtomicBoolean();cancels.put(id,cancel);
                running.incrementAndGet();
                pool.execute(()->{
                    // The request runs on a thread of its own that ends with it: what Ghidra keeps per thread goes too.
                    Object[] reply=new Object[1];
                    String text;
                    try{
                        if(!q.get("kind").getAsString().equals("op")||!READS.contains(q.getAsJsonObject("request").get("operation").getAsString()))wrote.set(true);
                        Thread request=new Thread(()->{InsightWcOps.cancel.set(cancel);reply[0]=answer(q,out);},"insight-request");
                        request.start();
                        try{request.join();}finally{cancels.remove(id);if(running.decrementAndGet()==0)releaseLeftovers();}
                        text="INSIGHT_HOST "+GSON.toJson(reply[0]);
                    }catch(Throwable failure){
                        failure.printStackTrace(System.err);
                        text="INSIGHT_HOST "+GSON.toJson(Map.of("id",q.get("id").getAsLong(),"error","failed","recycle",true,
                            "message",InsightWcOps.describe(failure)));
                    }
                    synchronized(out){out.println(text);out.flush();}
                });
            }
        }catch(IOException closed){/* The owner is gone. */}
        // Operations already running finish (a check-in is never cut off); nothing new starts.
        pool.shutdown();
        try{pool.awaitTermination(Long.MAX_VALUE,TimeUnit.DAYS);}catch(InterruptedException ignored){Thread.currentThread().interrupt();}
        System.exit(0);
    }
}

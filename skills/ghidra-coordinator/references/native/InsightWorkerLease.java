import com.google.gson.JsonObject;
import com.google.gson.JsonParser;
import com.sun.net.httpserver.HttpServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.HashMap;
import java.util.Map;
import java.util.UUID;
import java.util.concurrent.Executors;

/**
 * Idle cool-down of an owned context worker.
 *
 * A command holds the worker from its first use until it ends: `acquire` registers a holder, `renew` is its
 * heartbeat and `release` ends it. A held worker never retires. Without holders the worker retires once its
 * idle time has passed since the last release or renewal; a holder whose heartbeat stops (its owner died)
 * expires after `HOLD_MS`. `retire` asks an unheld worker to stop now (capacity eviction, runtime change).
 * Every decision is serialized under one monitor and, once retiring, every request is refused (409), so no
 * new command is admitted to a worker that is about to exit. Acknowledged work is saved before acknowledgement,
 * so retirement needs no save. A long gap between watchdog ticks (host suspend) shifts all deadlines by that
 * gap instead of retiring a worker whose holder could not run.
 */
final class InsightWorkerLease {
  private static final long HOLD_MS=180_000,TICK_MS=1_000,SUSPEND_GAP_MS=10_000;
  private static final Object LOCK=new Object();
  private static final Map<String,Long> holders=new HashMap<>();
  /** Holders released explicitly (bounded): their late heartbeat never re-holds the worker. */
  private static final java.util.LinkedHashSet<String> released=new java.util.LinkedHashSet<>();
  private static long deadline,lastActivity;
  private static String retiring;
  /** Admitted helper-script requests (running or waiting their turn); the worker never retires while any exists. */
  private static int scripts;
  /**
   * The holder whose command closed the project for a native Update or check-in. No helper script is admitted
   * until that command reopens it, or its hold ends (released, or expired because its owner died).
   */
  private static String parkedBy;
  private static final int MAX_SCRIPTS=4;
  private InsightWorkerLease(){}

  private static long now(){return System.nanoTime();}
  private static long nanos(long millis){return millis*1_000_000L;}

  /** Admit one helper-script request, or name why not: nothing is admitted to a retiring worker. */
  static String admitScript(){synchronized(LOCK){if(retiring!=null)return "retiring";if(parkedBy!=null&&!holders.containsKey(parkedBy))parkedBy=null;if(parkedBy!=null)return "parked";if(scripts>=MAX_SCRIPTS)return "busy";scripts++;lastActivity=now();return null;}}
  static void finishScript(){synchronized(LOCK){scripts--;lastActivity=now();}}

  static void start() throws Exception {
    String port=System.getenv("INSIGHT_WORKER_LEASE_PORT");
    if(port==null||port.isEmpty())return;
    long idleMillis=Long.parseLong(System.getenv("INSIGHT_WORKER_IDLE_MS"));
    if(idleMillis<1000)throw new IllegalArgumentException("Worker idle time is too short");
    long idle=nanos(idleMillis);
    byte[] expected=("Bearer "+System.getenv("GHIDRA_MCP_AUTH_TOKEN")).getBytes(StandardCharsets.UTF_8);
    Path root=Path.of(System.getenv("GHIDRA_MCP_FILE_ROOT"));
    long pid=ProcessHandle.current().pid();
    synchronized(LOCK){deadline=now()+idle;lastActivity=now();}
    HttpServer server=HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(),Integer.parseInt(port)),16);
    server.createContext("/insight/lease",exchange->{
      try{
        String authorization=exchange.getRequestHeaders().getFirst("Authorization");
        if(!"POST".equals(exchange.getRequestMethod())||authorization==null||!MessageDigest.isEqual(expected,authorization.getBytes(StandardCharsets.UTF_8))){
          exchange.sendResponseHeaders(401,-1);return;
        }
        JsonObject q;
        try{q=JsonParser.parseString(new String(exchange.getRequestBody().readNBytes(4096),StandardCharsets.UTF_8)).getAsJsonObject();}
        catch(RuntimeException malformed){exchange.sendResponseHeaders(400,-1);return;}
        String action=q.has("action")?q.get("action").getAsString():"",holder=q.has("holder")?q.get("holder").getAsString():"";
        if(!action.matches("acquire|renew|release|status|retire|park_held|unpark")||action.matches("acquire|renew|release|park_held")&&!holder.matches("[a-f0-9-]{36}")){
          exchange.sendResponseHeaders(400,-1);return;
        }
        int status=200;String state;int held,running;long idleFor;
        synchronized(LOCK){
          long t=now();
          if(retiring!=null&&!action.equals("status"))status=409;
          else switch(action){
            case "acquire"->{holders.put(holder,t+nanos(HOLD_MS));lastActivity=t;deadline=Math.max(deadline,t+idle);}
            // A heartbeat restores a hold that merely expired (missed renewals), never one released explicitly.
            case "renew"->{if(!released.contains(holder)){holders.put(holder,t+nanos(HOLD_MS));lastActivity=t;deadline=Math.max(deadline,t+idle);}}
            case "release"->{if(holder.equals(parkedBy))parkedBy=null;holders.remove(holder);released.add(holder);if(released.size()>1024)released.remove(released.iterator().next());lastActivity=t;deadline=t+idle;}
            case "retire"->{if(holders.isEmpty()&&scripts==0)retiring=q.has("reason")&&q.get("reason").getAsString().matches("[a-z_]{1,40}")?q.get("reason").getAsString():"retired";else status=423;}
            // Parking closes the project: refused while a helper script runs or waits, and none is admitted afterwards.
            case "park_held"->{if(scripts==0&&holders.containsKey(holder))parkedBy=holder;else status=423;}
            case "unpark"->parkedBy=null;
            default->{}
          }
          state=retiring!=null?"retiring":holders.isEmpty()?"idle":"held";held=holders.size();running=scripts;idleFor=holders.isEmpty()?Math.max(0,(t-lastActivity)/1_000_000L):0;
        }
        byte[] bytes=("{\"state\":\""+state+"\",\"pid\":"+pid+",\"idleMs\":"+idleMillis+",\"holders\":"+held+",\"scripts\":"+running+",\"idleForMs\":"+idleFor+"}").getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type","application/json");
        exchange.sendResponseHeaders(status,bytes.length);
        try(var out=exchange.getResponseBody()){out.write(bytes);}
      }finally{exchange.close();}
    });
    // Owned helper scripts run on this listener too. At most MAX_SCRIPTS requests hold a thread, so a heartbeat
    // always finds one; lease decisions stay serialized under LOCK.
    server.createContext("/insight/script",exchange->InsightOwnedScripts.handle(exchange,expected));
    server.createContext("/insight/open",exchange->InsightOwnedScripts.open(exchange,expected));
    server.setExecutor(Executors.newFixedThreadPool(MAX_SCRIPTS+4,r->{Thread t=new Thread(r,"insight-worker-lease");t.setDaemon(true);return t;}));
    server.start();
    Thread watchdog=new Thread(()->{
      String reason;
      try{
        long previous=now();
        while(true){
          Thread.sleep(TICK_MS);
          synchronized(LOCK){
            long t=now(),gap=t-previous-nanos(TICK_MS);previous=t;
            if(gap>nanos(SUSPEND_GAP_MS)){deadline+=gap;holders.replaceAll((id,expiry)->expiry+gap);}
            holders.values().removeIf(expiry->t-expiry>0);
            // A park ends with its holder, here and not at the next request: a late heartbeat cannot revive it.
            if(parkedBy!=null&&!holders.containsKey(parkedBy))parkedBy=null;
            if(retiring==null&&holders.isEmpty()&&scripts==0&&t-deadline>=0)retiring="idle_timeout";
            if(retiring!=null){reason=retiring;break;}
          }
        }
        server.stop(0);
        Path receipt=root.resolve("idle-exit.json"),temporary=root.resolve("idle-exit.json.new-"+UUID.randomUUID());
        Files.writeString(temporary,"{\"schema\":1,\"pid\":"+pid+",\"at\":\""+Instant.now()+"\",\"idleMs\":"+idleMillis+",\"reason\":\""+reason+"\"}");
        Files.move(temporary,receipt,StandardCopyOption.REPLACE_EXISTING,StandardCopyOption.ATOMIC_MOVE);
      }catch(Throwable ignored){/* Retirement proceeds; the coordinator then records an unknown stop reason. */}
      System.exit(0);
    },"insight-idle-retirement");
    watchdog.setDaemon(true);watchdog.start();
  }
}

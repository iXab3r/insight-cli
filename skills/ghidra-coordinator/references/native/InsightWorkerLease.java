import com.sun.net.httpserver.HttpServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.UUID;
import java.util.concurrent.Executors;

/**
 * Idle cool-down of an owned context worker. The coordinator renews the lease when a command starts, every
 * minute while it runs and when it ends; the worker exits by itself once the lease has not been renewed for the
 * configured idle time. A renewal and the retirement decision are serialized: after retirement starts every
 * renewal is refused (409), so a coordinator never dispatches work to a worker that is about to exit.
 * Acknowledged work is saved before acknowledgement, so retirement needs no save.
 */
final class InsightWorkerLease {
  private static final Object LOCK=new Object();
  private static long deadline;
  private static boolean retiring;
  private InsightWorkerLease(){}

  static void start() throws Exception {
    String port=System.getenv("INSIGHT_WORKER_LEASE_PORT");
    if(port==null||port.isEmpty())return;
    long idleMillis=Long.parseLong(System.getenv("INSIGHT_WORKER_IDLE_MS"));
    if(idleMillis<1000)throw new IllegalArgumentException("Worker idle time is too short");
    long idle=idleMillis*1_000_000L;
    byte[] expected=("Bearer "+System.getenv("GHIDRA_MCP_AUTH_TOKEN")).getBytes(StandardCharsets.UTF_8);
    Path root=Path.of(System.getenv("GHIDRA_MCP_FILE_ROOT"));
    long pid=ProcessHandle.current().pid();
    synchronized(LOCK){deadline=System.nanoTime()+idle;}
    HttpServer server=HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(),Integer.parseInt(port)),16);
    server.createContext("/insight/lease",exchange->{
      try{
        String authorization=exchange.getRequestHeaders().getFirst("Authorization");
        if(!"POST".equals(exchange.getRequestMethod())||authorization==null||!MessageDigest.isEqual(expected,authorization.getBytes(StandardCharsets.UTF_8))){
          exchange.sendResponseHeaders(401,-1);return;
        }
        int status;String body;
        synchronized(LOCK){
          if(retiring){status=409;body="{\"state\":\"retiring\",\"pid\":"+pid+"}";}
          else{deadline=System.nanoTime()+idle;status=200;body="{\"state\":\"held\",\"pid\":"+pid+",\"idleMs\":"+idleMillis+"}";}
        }
        byte[] bytes=body.getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type","application/json");
        exchange.sendResponseHeaders(status,bytes.length);
        try(var out=exchange.getResponseBody()){out.write(bytes);}
      }finally{exchange.close();}
    });
    server.setExecutor(Executors.newSingleThreadExecutor(r->{Thread t=new Thread(r,"insight-worker-lease");t.setDaemon(true);return t;}));
    server.start();
    Thread watchdog=new Thread(()->{
      try{
        while(true){
          Thread.sleep(5000);
          synchronized(LOCK){if(System.nanoTime()-deadline<0)continue;retiring=true;}
          break;
        }
        server.stop(0);
        Path receipt=root.resolve("idle-exit.json"),temporary=root.resolve("idle-exit.json.new-"+UUID.randomUUID());
        Files.writeString(temporary,"{\"schema\":1,\"pid\":"+pid+",\"at\":\""+Instant.now()+"\",\"idleMs\":"+idleMillis+"}");
        Files.move(temporary,receipt,StandardCopyOption.REPLACE_EXISTING,StandardCopyOption.ATOMIC_MOVE);
      }catch(Throwable ignored){/* Retirement proceeds; the coordinator then records an unknown stop reason. */}
      System.exit(0);
    },"insight-idle-retirement");
    watchdog.setDaemon(true);watchdog.start();
  }
}

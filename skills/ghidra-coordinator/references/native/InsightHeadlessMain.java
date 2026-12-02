import com.xebyte.core.NamingPolicy;
import com.xebyte.headless.GhidraMCPHeadlessServer;

/** Preserve caller-selected names in the owned facade, including structure fields. */
class InsightHeadlessMain {
  public static void main(String[] args) throws Exception {
    insight.nativecheckout.InsightOfflineAuthenticator.install();
    InsightWorkerLease.start();
    NamingPolicy.getInstance().setStrictNamingEnforcement(false, "insight facade");
    // The steps of GhidraMCPHeadlessServer.main, keeping the instance so that owned helper scripts can run in-process.
    GhidraMCPHeadlessServer server=new GhidraMCPHeadlessServer();
    InsightOwnedScripts.bind(server);
    try{server.launch(new ghidra.GhidraApplicationLayout(),args);}
    catch(Exception failure){
      System.err.println("Failed to launch headless server: "+failure.getMessage());failure.printStackTrace();System.exit(1);
    }
  }
}

import com.xebyte.core.NamingPolicy;
import com.xebyte.headless.GhidraMCPHeadlessServer;

/** Preserve caller-selected names in the owned facade, including structure fields. */
class InsightHeadlessMain {
  public static void main(String[] args) throws Exception {
    insight.nativecheckout.InsightOfflineAuthenticator.install();
    InsightWorkerLease.start();
    NamingPolicy.getInstance().setStrictNamingEnforcement(false, "insight facade");
    GhidraMCPHeadlessServer.main(args);
  }
}

/** Starts the worker's idle lease alone, without Ghidra: the lease decides from its own requests and clock. */
public class WorkerLeaseFixture {
    public static void main(String[] args)throws Exception {
        InsightWorkerLease.start();
        System.out.println("LEASE_READY");System.out.flush();
        Thread.sleep(Long.MAX_VALUE);
    }
}

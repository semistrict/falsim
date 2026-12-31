import java.util.concurrent.CountDownLatch;
public class Ledger {
    static final CountDownLatch ready = new CountDownLatch(1);
    static final CountDownLatch release = new CountDownLatch(1);

    static void parkedCredit() {
        ready.countDown();
        try {
            release.await();
        } catch (InterruptedException e) {
            throw new AssertionError(e);
        }
    }

    public static void main(String[] args) throws Exception {
        Thread parked = Thread.ofVirtual().name("parked-credit").start(Ledger::parkedCredit);
        ready.await();
        Thread.ofVirtual().start(() -> System.out.println("ready to inspect")).join();
        Thread.sleep(60000);
        release.countDown();
        parked.join();
    }
}

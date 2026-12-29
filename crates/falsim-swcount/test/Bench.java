import java.util.HashMap;

public class Bench {
    static long collatzSum(int limit) {
        long total = 0;
        for (int start = 2; start <= limit; start++) {
            long x = start;
            long steps = 0;
            while (x != 1) {
                if ((x & 1L) == 0L) {
                    x >>>= 1;
                } else {
                    x = 3L * x + 1L;
                }
                steps++;
            }
            total += steps;
        }
        return total;
    }

    static int probeLength(String s) {
        return s.length();
    }

    public static void main(String[] args) {
        int scale = args.length > 0 ? Integer.parseInt(args[0]) : 1;

        // Warm up C1/C2 JIT tiers and exercise HotSpot CodeCache patching.
        long acc = 0;
        for (int round = 0; round < 5 * scale; round++) {
            acc += collatzSum(40000);
        }

        // Exercise heap allocations, HashMap, and GC.
        long lenSum = 0;
        for (int s = 0; s < scale; s++) {
            HashMap<Integer, String> map = new HashMap<>(16384);
            for (int i = 0; i < 30000; i++) {
                map.put(i, "val-" + (i * 17));
            }
            for (int i = 0; i < 30000; i++) {
                lenSum += probeLength(map.get(i));
            }
        }

        // Exercise HotSpot implicit SIGSEGV null-check trap handler.
        int npeCaught = 0;
        for (int i = 0; i < 5; i++) {
            try {
                lenSum += probeLength(null);
            } catch (NullPointerException e) {
                npeCaught++;
            }
        }

        System.out.println("java_ok acc=" + acc + " lenSum=" + lenSum + " npe=" + npeCaught);
    }
}

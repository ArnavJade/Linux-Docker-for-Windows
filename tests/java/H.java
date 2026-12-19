// JVM smoke test (gate s3-java): thread pool, GC, implicit null/bounds checks
// (SIGSEGV-based in HotSpot), ProcessBuilder child. Expected sum: 16*fib(27)+2.
import java.util.*; import java.util.concurrent.*;
public class H {
  static long fib(int n){ return n<2?n:fib(n-1)+fib(n-2); }
  public static void main(String[] a) throws Exception {
    long t0=System.nanoTime();
    ExecutorService ex = Executors.newFixedThreadPool(8);
    List<Future<Long>> fs = new ArrayList<>();
    for (int i=0;i<16;i++) fs.add(ex.submit(() -> fib(27)));
    long s=0; for (Future<Long> f: fs) s+=f.get();
    ex.shutdown();
    List<byte[]> junk = new ArrayList<>();
    for (int i=0;i<2000;i++){ junk.add(new byte[100000]); if (junk.size()>50) junk.clear(); }
    System.gc();
    try { Object o=null; o.hashCode(); } catch (NullPointerException e) { s+=1; }
    try { int[] z=new int[1]; z[2]=1; } catch (ArrayIndexOutOfBoundsException e) { s+=1; }
    Process p = new ProcessBuilder("sh","-c","echo child").start();
    String out = new String(p.getInputStream().readAllBytes()).trim();
    System.out.println("sum="+s+" child="+out+" rc="+p.waitFor()+" ms="+(System.nanoTime()-t0)/1000000);
  }
}

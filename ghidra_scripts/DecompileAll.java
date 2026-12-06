//Decompile every non-external function to <outdir>/<program>.c plus an index TSV.
//Optional second script argument: max total decompile seconds (0 = unlimited).
//@category Export
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import java.io.*;

public class DecompileAll extends GhidraScript {
  @Override
  public void run() throws Exception {
    String[] sargs = getScriptArgs();
    File outDir = new File(sargs[0]);
    long maxTotalSec = 0L;
    if (sargs.length > 1 && sargs[1] != null && !sargs[1].isEmpty()) {
      try {
        maxTotalSec = Long.parseLong(sargs[1]);
      } catch (NumberFormatException ignored) {
        maxTotalSec = 0L;
      }
    }
    long deadline = maxTotalSec > 0 ? System.nanoTime() + maxTotalSec * 1_000_000_000L : 0L;

    outDir.mkdirs();
    String base = currentProgram.getName();
    DecompInterface d = new DecompInterface();
    d.setOptions(new DecompileOptions());
    d.toggleCCode(true);
    d.toggleSyntaxTree(false);
    d.setSimplificationStyle("decompile");
    if (!d.openProgram(currentProgram)) throw new Exception("decompiler open failed: " + d.getLastMessage());
    int ok = 0, fail = 0;
    boolean truncated = false;
    try (PrintWriter c = new PrintWriter(new BufferedWriter(new OutputStreamWriter(
             new FileOutputStream(new File(outDir, base + ".c")), "UTF-8")));
         PrintWriter idx = new PrintWriter(new File(outDir, base + ".functions.tsv"), "UTF-8")) {
      c.println("// Ghidra " + getGhidraVersion() + " decompiler output for " + base
          + " (image base " + currentProgram.getImageBase() + "). Not original source.");
      idx.println("entry\tname\tbody_bytes\tthunk\tstatus");
      FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
      while (it.hasNext() && !monitor.isCancelled()) {
        int fnTimeout = 180;
        if (maxTotalSec > 0) {
          long remSec = (deadline - System.nanoTime()) / 1_000_000_000L;
          if (remSec <= 0) {
            c.println("\n// ===== STOPPED: total decompile timeout (" + maxTotalSec + "s) reached after "
                + ok + " ok, " + fail + " failed =====");
            truncated = true;
            break;
          }
          fnTimeout = (int) Math.min(180L, Math.max(1L, remSec));
        }
        Function f = it.next();
        if (f.isExternal()) continue;
        String hdr = "\n// ===== " + f.getName(true) + " @ " + f.getEntryPoint() + (f.isThunk() ? " [thunk]" : "");
        DecompileResults r = d.decompileFunction(f, fnTimeout, monitor);
        String st;
        if (r != null && r.decompileCompleted() && r.getDecompiledFunction() != null) {
          c.println(hdr + " =====");
          c.print(r.getDecompiledFunction().getC());
          st = "ok"; ok++;
        } else {
          String msg = (r == null ? "null result" : String.valueOf(r.getErrorMessage())).replace('\n', ' ');
          c.println(hdr + " : DECOMPILE FAILED: " + msg + " =====");
          st = "failed"; fail++;
        }
        idx.println(f.getEntryPoint() + "\t" + f.getName(true) + "\t" + f.getBody().getNumAddresses()
            + "\t" + f.isThunk() + "\t" + st);
        if ((ok + fail) % 100 == 0) {
          c.flush();
          idx.flush();
        }
      }
    } finally {
      d.dispose();
    }
    println("DECOMPILE_SUMMARY\t" + base + "\tok=" + ok + "\tfailed=" + fail
        + (truncated ? "\ttruncated=true" : ""));
  }
}

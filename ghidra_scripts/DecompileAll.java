//Decompile every non-external function to <outdir>/<program>.c plus an index TSV.
//@category Export
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.listing.*;
import java.io.*;

public class DecompileAll extends GhidraScript {
  @Override
  public void run() throws Exception {
    File outDir = new File(getScriptArgs()[0]);
    outDir.mkdirs();
    String base = currentProgram.getName();
    DecompInterface d = new DecompInterface();
    d.setOptions(new DecompileOptions());
    d.toggleCCode(true);
    d.toggleSyntaxTree(false);
    d.setSimplificationStyle("decompile");
    if (!d.openProgram(currentProgram)) throw new Exception("decompiler open failed: " + d.getLastMessage());
    int ok = 0, fail = 0;
    try (PrintWriter c = new PrintWriter(new BufferedWriter(new OutputStreamWriter(
             new FileOutputStream(new File(outDir, base + ".c")), "UTF-8")));
         PrintWriter idx = new PrintWriter(new File(outDir, base + ".functions.tsv"), "UTF-8")) {
      c.println("// Ghidra " + getGhidraVersion() + " decompiler output for " + base
          + " (image base " + currentProgram.getImageBase() + "). Not original source.");
      idx.println("entry\tname\tbody_bytes\tthunk\tstatus");
      FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
      while (it.hasNext() && !monitor.isCancelled()) {
        Function f = it.next();
        if (f.isExternal()) continue;
        String hdr = "\n// ===== " + f.getName(true) + " @ " + f.getEntryPoint() + (f.isThunk() ? " [thunk]" : "");
        DecompileResults r = d.decompileFunction(f, 180, monitor);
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
      }
    } finally {
      d.dispose();
    }
    println("DECOMPILE_SUMMARY\t" + base + "\tok=" + ok + "\tfailed=" + fail);
  }
}

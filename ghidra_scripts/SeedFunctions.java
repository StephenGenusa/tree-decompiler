//Create functions at the addresses in a seed TSV and apply names, then re-run analysis.
//Seed file: one "<hex address>\t<name or empty>\t<A|T>" per line (A = ARM mode, T = Thumb; default A). Use for binaries whose virtual methods
//are reached only through vtables, so auto-analysis never makes them functions.
//@category Analysis
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.lang.Register;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.SourceType;
import java.io.*;
import java.math.BigInteger;

public class SeedFunctions extends GhidraScript {
  @Override
  public void run() throws Exception {
    String seedPath = getScriptArgs()[0];
    Register tmode = currentProgram.getProgramContext().getRegister("TMode");
    int created = 0, named = 0, failed = 0;
    try (BufferedReader r = new BufferedReader(new FileReader(seedPath))) {
      String line;
      while ((line = r.readLine()) != null) {
        String[] p = line.split("\t", -1);
        if (p[0].isEmpty()) continue;
        Address a = toAddr(Long.parseLong(p[0], 16));
        Function f = getFunctionAt(a);
        if (f == null) {
          if (getInstructionAt(a) == null) {
            if (tmode != null) {
              boolean thumb = p.length > 2 && p[2].equals("T");
              try { currentProgram.getProgramContext().setValue(tmode, a, a, thumb ? BigInteger.ONE : BigInteger.ZERO); }
              catch (Exception e) { /* context already fixed by existing code */ }
            }
            disassemble(a);
          }
          f = createFunction(a, null);
          if (f != null) created++; else { failed++; continue; }
        }
        if (p.length > 1 && !p[1].isEmpty()) {
          f.setName(p[1], SourceType.USER_DEFINED);
          named++;
        }
      }
    }
    analyzeChanges(currentProgram);
    println("SEED_SUMMARY\tcreated=" + created + "\tnamed=" + named + "\tfailed=" + failed);
  }
}

import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
public class DumpOne extends GhidraScript {
    public void run() throws Exception {
        long[] t = { 0x140fefd50L, 0x14236dd40L };  // key ref fn + "Registered encryption key" / mount fn
        DecompInterface d = new DecompInterface();
        d.openProgram(currentProgram);
        for (long a : t) {
            Address ad = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(a);
            Function f = getFunctionContaining(ad);
            if (f == null) { println("=== no fn @ "+Long.toHexString(a)); continue; }
            println("================= "+f.getName()+" @ "+f.getEntryPoint()+" =================");
            DecompileResults r = d.decompileFunction(f, 120, monitor);
            println(r != null && r.decompileCompleted() ? r.getDecompiledFunction().getC() : "(fail)");
        }
        d.dispose();
    }
}

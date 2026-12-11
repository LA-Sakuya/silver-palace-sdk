import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
public class FindGlobalUse extends GhidraScript {
    public void run() throws Exception {
        long g = 0x14c863010L;
        Address ga = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(g);
        println("#### xrefs to DAT_14c863010 ####");
        DecompInterface d = new DecompInterface(); d.openProgram(currentProgram);
        java.util.HashSet<Long> seen = new java.util.HashSet<>();
        for (Reference r : getReferencesTo(ga)) {
            Function f = getFunctionContaining(r.getFromAddress());
            println("  from " + r.getFromAddress() + (f!=null? " in "+f.getName()+" @ "+f.getEntryPoint():" (no fn)"));
            if (f != null && seen.add(f.getEntryPoint().getOffset())) {
                DecompileResults res = d.decompileFunction(f, 90, monitor);
                if (res != null && res.decompileCompleted()) {
                    println("---- "+f.getName()+" ----");
                    println(res.getDecompiledFunction().getC());
                }
            }
        }
        d.dispose();
    }
}

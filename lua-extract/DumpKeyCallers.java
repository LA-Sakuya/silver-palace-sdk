// The AES routines take the key as a parameter; find who calls them and decompile those callers
// so we can see what 32-byte key buffer / global they load. Headless postScript, Ghidra 11.3.2.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import java.util.HashSet;

public class DumpKeyCallers extends GhidraScript {
    @Override
    public void run() throws Exception {
        long[] keyScheds = { 0x1413793c0L, 0x146115270L };
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        HashSet<Long> seen = new HashSet<>();
        for (long t : keyScheds) {
            Address target = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(t);
            println("######## callers of " + Long.toHexString(t) + " ########");
            ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(target);
            for (Reference r : refs) {
                Address from = r.getFromAddress();
                Function caller = getFunctionContaining(from);
                if (caller == null) { println("  call from " + from + " (no function)"); continue; }
                long key = caller.getEntryPoint().getOffset();
                if (!seen.add(key)) continue;
                println("==== caller " + caller.getName() + " @ " + caller.getEntryPoint() + " ====");
                DecompileResults res = decomp.decompileFunction(caller, 90, monitor);
                if (res != null && res.decompileCompleted()) {
                    println(res.getDecompiledFunction().getC());
                } else {
                    println("(decompile failed)");
                }
            }
        }
        decomp.dispose();
    }
}

// Decompile the AES routines and the luaL_newstate candidate found by the other scripts, so we
// can read where the pak AES key comes from. Headless postScript for Ghidra 11.3.2.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.DecompInterface;
import ghidra.app.decompiler.DecompileResults;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;

public class DumpKeyFunctions extends GhidraScript {
    @Override
    public void run() throws Exception {
        long[] targets = {
            0x1413793c0L, 0x141379b00L, 0x146115270L,  // AES candidates
            0x148d62b20L, 0x148d63b20L                  // luaL_newstate + panic handler
        };
        DecompInterface decomp = new DecompInterface();
        decomp.openProgram(currentProgram);
        for (long t : targets) {
            Address addr = currentProgram.getAddressFactory().getDefaultAddressSpace().getAddress(t);
            Function fn = getFunctionContaining(addr);
            if (fn == null) {
                println("=== no function at " + Long.toHexString(t) + " ===");
                continue;
            }
            println("================= " + fn.getName() + " @ " + fn.getEntryPoint() + " =================");
            DecompileResults res = decomp.decompileFunction(fn, 120, monitor);
            if (res != null && res.decompileCompleted()) {
                println(res.getDecompiledFunction().getC());
            } else {
                println("(decompile failed)");
            }
        }
        decomp.dispose();
    }
}

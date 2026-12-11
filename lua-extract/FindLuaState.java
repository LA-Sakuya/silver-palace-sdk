// project: basilica (lua-extract), Ghidra headless post-script
// Anchor: Lua 5.4's default panic handler prints the unique literal
// "PANIC: unprotected error in call to Lua API (%s)\n" (lauxlib.c, function `panic`).
// luaL_newstate() does `lua_atpanic(L, &panic);` right after lua_newstate() succeeds, so:
//   string "PANIC: unprotected error..." -> xref (data ref, address-of) -> panic() function
//   panic() function address -> xref (data ref, taking its address to pass to lua_atpanic)
//     -> containing function == luaL_newstate candidate
//   luaL_newstate candidate -> xrefs (calls) -> whoever creates the game's Lua state
//
// This is a locator: report every hop so a human can eyeball which candidate is real
// (there may be only one Lua VM in this binary, but don't assume -- print everything).

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.Instruction;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;

import java.util.*;

public class FindLuaState extends GhidraScript {

    private static final byte[] NEEDLE =
        "PANIC: unprotected error in call to Lua API".getBytes();

    @Override
    protected void run() throws Exception {
        Memory memory = currentProgram.getMemory();
        Address strAddr = memory.findBytes(currentProgram.getMinAddress(), NEEDLE, null, true, monitor);
        if (strAddr == null) {
            println("[!] panic string not found in this program's memory map (should have been found via raw file scan at exe-relative offset 0xb9be228 -- check imagebase/section mapping)");
            return;
        }
        println("[*] panic string at " + strAddr);

        Set<Function> panicCandidates = new LinkedHashSet<>();
        for (Reference ref : refsTo(strAddr)) {
            Address from = ref.getFromAddress();
            Function fn = getFunctionContaining(from);
            println("    string xref from " + from + (fn != null ? " in " + fn.getName() + " @ " + fn.getEntryPoint() : " (no function)"));
            if (fn != null) panicCandidates.add(fn);
        }

        // No direct reference? The string's address may itself be stored as an 8-byte pointer
        // constant somewhere (a format-string table, a local on-stack init via two movs, etc).
        // Search for that pointer value anywhere in memory and chase references to *that* slot.
        if (panicCandidates.isEmpty()) {
            println("[*] no direct xrefs -- scanning for the string's address stored as a raw 8-byte pointer constant");
            byte[] ptrBytes = longToLeBytes(strAddr.getOffset());
            Address scanFrom = currentProgram.getMinAddress();
            int found = 0;
            while (found < 50) {
                Address hit = memory.findBytes(scanFrom, ptrBytes, null, true, monitor);
                if (hit == null) break;
                println("    pointer constant to panic string at " + hit);
                for (Reference ref : refsTo(hit)) {
                    Address from = ref.getFromAddress();
                    Function fn = getFunctionContaining(from);
                    println("        xref from " + from + (fn != null ? " in " + fn.getName() + " @ " + fn.getEntryPoint() : " (no function)"));
                    if (fn != null) panicCandidates.add(fn);
                }
                found++;
                scanFrom = hit.add(1);
                if (scanFrom.compareTo(currentProgram.getMaxAddress()) >= 0) break;
            }
        }

        for (Function panicFn : panicCandidates) {
            println("[*] treating " + panicFn.getName() + " @ " + panicFn.getEntryPoint() + " as panic() candidate");
            Address entry = panicFn.getEntryPoint();
            Set<Function> luaLNewstateCandidates = new LinkedHashSet<>();
            for (Reference ref : refsTo(entry)) {
                Address from = ref.getFromAddress();
                Function fn = getFunctionContaining(from);
                println("    address-of xref from " + from + (fn != null ? " in " + fn.getName() + " @ " + fn.getEntryPoint() : " (no function, possibly a vtable/data slot)"));
                if (fn != null) luaLNewstateCandidates.add(fn);
            }

            for (Function newstateFn : luaLNewstateCandidates) {
                println("  [*] treating " + newstateFn.getName() + " @ " + newstateFn.getEntryPoint() + " as luaL_newstate candidate");
                for (Reference ref : refsTo(newstateFn.getEntryPoint())) {
                    Address from = ref.getFromAddress();
                    Function fn = getFunctionContaining(from);
                    println("      called from " + from + (fn != null ? " in " + fn.getName() + " @ " + fn.getEntryPoint() : " (no function)"));
                }
            }
        }
    }

    private byte[] longToLeBytes(long v) {
        byte[] b = new byte[8];
        for (int i = 0; i < 8; i++) {
            b[i] = (byte) (v & 0xFF);
            v >>>= 8;
        }
        return b;
    }

    private List<Reference> refsTo(Address addr) {
        List<Reference> out = new ArrayList<>();
        ReferenceIterator it = currentProgram.getReferenceManager().getReferencesTo(addr);
        int count = 0;
        while (it.hasNext() && count < 100) {
            out.add(it.next());
            count++;
        }
        return out;
    }
}

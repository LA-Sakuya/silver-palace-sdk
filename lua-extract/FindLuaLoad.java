// project: basilica (lua-extract), Ghidra headless post-script.
// Locate the Lua 5.4 chunk-loading entry points so a runtime shim can hook them and dump every
// script (source or bytecode) + chunkname as it enters the VM, bypassing pak encryption.
//
// Anchors (Lua 5.4 source literals on the load path):
//   checkmode()      -> "attempt to load a %s chunk (mode is '%s')"   (ldo.c)
//   luaL_loadfilex() -> "@%s", "=stdin", "rb"                          (lauxlib.c) -- cluster marker
//   luaU_undump()    -> "\x1bLua" (LUA_SIGNATURE) + "binary"/"text" fed into checkmode
// For each hit we print the containing function, its RVA (entry - imagebase), its callers (to
// climb checkmode -> f_parser -> lua_load), and a 24-byte entry signature for pattern scanning.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.Function;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.symbol.Reference;
import java.util.*;

public class FindLuaLoad extends GhidraScript {

    long imagebase;

    String rva(Address a) {
        return String.format("RVA=0x%x", a.getOffset() - imagebase);
    }

    String sig(Address entry) throws Exception {
        byte[] b = new byte[24];
        try { currentProgram.getMemory().getBytes(entry, b); } catch (Exception e) { return "?"; }
        StringBuilder s = new StringBuilder();
        for (byte x : b) s.append(String.format("%02X ", x & 0xff));
        return s.toString().trim();
    }

    void reportString(String label, byte[] needle) throws Exception {
        Memory mem = currentProgram.getMemory();
        Address at = mem.findBytes(currentProgram.getMinAddress(), needle, null, true, monitor);
        if (at == null) { println("[!] " + label + ": NOT FOUND"); return; }
        println("\n==== anchor " + label + " @ " + at + " ====");
        for (Reference r : getReferencesTo(at)) {
            Function fn = getFunctionContaining(r.getFromAddress());
            if (fn == null) { println("   xref from " + r.getFromAddress() + " (no func)"); continue; }
            println("   >> " + fn.getName() + " @ " + fn.getEntryPoint() + "  " + rva(fn.getEntryPoint()));
            println("      sig: " + sig(fn.getEntryPoint()));
            // climb one level: who calls this function
            for (Reference cr : getReferencesTo(fn.getEntryPoint())) {
                Function caller = getFunctionContaining(cr.getFromAddress());
                if (caller != null && !caller.equals(fn))
                    println("        <- caller " + caller.getName() + " @ " + caller.getEntryPoint() + "  " + rva(caller.getEntryPoint()));
            }
        }
    }

    @Override
    protected void run() throws Exception {
        imagebase = currentProgram.getImageBase().getOffset();
        println("imagebase = 0x" + Long.toHexString(imagebase));
        println("luaL_newstate known @ 0x148d62b20  RVA=0x" + Long.toHexString(0x148d62b20L - imagebase));

        reportString("checkmode", "attempt to load a %s chunk".getBytes());
        reportString("loadfilex_at", "@%s".getBytes());
        reportString("loadfilex_stdin", "=stdin".getBytes());
        reportString("reader_rb", "reading".getBytes());
        reportString("too_many", "too many results to unpack".getBytes()); // nearby auxlib, ignore if absent
        // LUA_SIGNATURE: ESC 'L' 'u' 'a'
        reportString("lua_signature", new byte[]{0x1b, 'L', 'u', 'a'});
        println("\n[done]");
    }
}

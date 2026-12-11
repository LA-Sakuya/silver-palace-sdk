// project: basilica (lua-extract), Ghidra headless post-script
// Lists every function whose demangled name mentions AES/crypto/pak-encryption related terms,
// so we can go find the actual key-loading code by name instead of blind data scanning.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.listing.Function;
import ghidra.program.model.listing.FunctionIterator;

import java.util.*;

public class ListCryptoFunctions extends GhidraScript {

    private static final String[] NEEDLES = {
        "aes", "crypto", "cipher", "decrypt", "encrypt", "rijndael",
        "pak", "fencryptionkey", "faes"
    };

    @Override
    protected void run() throws Exception {
        FunctionIterator it = currentProgram.getFunctionManager().getFunctions(true);
        int count = 0;
        while (it.hasNext()) {
            Function fn = it.next();
            String name = fn.getName();
            String lower = name.toLowerCase();
            for (String needle : NEEDLES) {
                if (lower.contains(needle)) {
                    println("[fn] " + fn.getEntryPoint() + "  " + name);
                    count++;
                    break;
                }
            }
        }
        println("[*] total matching functions: " + count);
    }
}

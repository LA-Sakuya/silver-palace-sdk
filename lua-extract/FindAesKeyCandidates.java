// project: basilica (lua-extract), Ghidra headless post-script
// Usage: support/analyzeHeadless.bat <project-dir> <project-name> -process <binary> \
//          -postScript FindAesKeyCandidates.java -scriptPath <this file's dir>
//
// Goal: locate the AES Rijndael S-box table inside SilverPalaceClient-Win64-Shipping.exe,
// follow every xref to it, and for each referencing function look for a 32-byte constant blob
// passed alongside (the pak encryption key is a `static const uint8[32]` baked into the binary,
// most likely loaded via LEA right before/after the code that sets up the AES context). This is
// a locator, not a cracker -- it only reports candidates for a human (or a follow-up pass) to
// confirm against the known pak EncryptionKeyGuid behavior.

import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.Memory;
import ghidra.program.model.mem.MemoryBlock;
import ghidra.program.model.symbol.Reference;
import ghidra.program.model.symbol.ReferenceIterator;
import ghidra.util.task.TaskMonitor;

import java.util.*;

public class FindAesKeyCandidates extends GhidraScript {

    private static final byte[] SBOX_HEAD = new byte[] {
        (byte) 0x63, (byte) 0x7c, (byte) 0x77, (byte) 0x7b, (byte) 0xf2, (byte) 0x6b, (byte) 0x6f, (byte) 0xc5,
        (byte) 0x30, (byte) 0x01, (byte) 0x67, (byte) 0x2b, (byte) 0xfe, (byte) 0xd7, (byte) 0xab, (byte) 0x76,
    };

    @Override
    protected void run() throws Exception {
        Memory memory = currentProgram.getMemory();
        List<Address> sboxHits = findBytes(SBOX_HEAD, memory);
        println("[*] AES S-box head matches: " + sboxHits.size());
        for (Address sbox : sboxHits) {
            println("[*] S-box candidate at " + sbox);
            reportXrefs(sbox);
        }

        // Independent pass: a 32-byte array with Shannon entropy close to 8 bits/byte, sitting in
        // a data/rodata section, referenced from exactly one or two functions, is the other
        // generic signature of an embedded symmetric key (as opposed to a lookup table, which is
        // referenced from many places and/or has visible structure). This is noisy -- expect
        // false positives, especially other hashes/salts/nonces the engine or third-party libs
        // (OpenColorIO, play_pc_sdk, PerfSight) may embed. Report candidates, do not trust blindly.
        println("[*] Scanning for high-entropy 32-byte blocks referenced by <=2 functions...");
        scanHighEntropyBlocks(memory);
    }

    private List<Address> findBytes(byte[] pattern, Memory memory) throws Exception {
        List<Address> hits = new ArrayList<>();
        Address start = currentProgram.getMinAddress();
        Address found = memory.findBytes(start, pattern, null, true, monitor);
        while (found != null) {
            hits.add(found);
            Address next = found.add(1);
            if (next.compareTo(currentProgram.getMaxAddress()) >= 0) break;
            found = memory.findBytes(next, pattern, null, true, monitor);
        }
        return hits;
    }

    private void reportXrefs(Address target) {
        ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(target);
        int count = 0;
        while (refs.hasNext() && count < 50) {
            Reference ref = refs.next();
            Address from = ref.getFromAddress();
            Function fn = getFunctionContaining(from);
            println("    xref from " + from + (fn != null ? " in " + fn.getName() + " @ " + fn.getEntryPoint() : " (no containing function)"));
            count++;
        }
        if (count == 0) {
            println("    (no xrefs recorded -- table may only be reached via computed/indexed access Ghidra didn't resolve as a direct reference)");
        }
    }

    private void scanHighEntropyBlocks(Memory memory) throws Exception {
        MemoryBlock[] blocks = memory.getBlocks();
        int reported = 0;
        for (MemoryBlock block : blocks) {
            if (!block.isInitialized() || block.isExecute()) continue;
            if (!(block.getName().contains("rdata") || block.getName().contains("data"))) continue;

            Address addr = block.getStart();
            Address end = block.getEnd();
            long length = block.getSize();
            if (length > 64L * 1024 * 1024) {
                println("[!] skipping oversized block " + block.getName() + " (" + length + " bytes) -- scan it separately if needed");
                continue;
            }

            byte[] data = new byte[(int) length];
            block.getBytes(addr, data);

            for (int i = 0; i + 32 <= data.length; i += 4) {
                if (reported >= 200) {
                    println("[!] hit 200 candidates, stopping this block early -- narrow the heuristic before re-running");
                    return;
                }
                double entropy = shannonEntropy(data, i, 32);
                if (entropy < 7.5) continue; // real keys/ciphertext read close to 8.0; plain data rarely does

                Address candidate = addr.add(i);
                ReferenceIterator refs = currentProgram.getReferenceManager().getReferencesTo(candidate);
                int refCount = 0;
                Function firstFn = null;
                while (refs.hasNext()) {
                    Reference ref = refs.next();
                    refCount++;
                    if (firstFn == null) firstFn = getFunctionContaining(ref.getFromAddress());
                    if (refCount > 2) break;
                }
                if (refCount == 0 || refCount > 2) continue; // key should be touched by very little code

                StringBuilder hex = new StringBuilder();
                for (int j = 0; j < 32; j++) hex.append(String.format("%02x", data[i + j]));
                println("[candidate] " + candidate + " entropy=" + String.format("%.2f", entropy)
                        + " refs=" + refCount
                        + (firstFn != null ? " fn=" + firstFn.getName() : "")
                        + " bytes=" + hex);
                reported++;
            }
        }
        println("[*] total high-entropy candidates reported: " + reported);
    }

    private double shannonEntropy(byte[] data, int offset, int length) {
        int[] counts = new int[256];
        for (int i = 0; i < length; i++) counts[data[offset + i] & 0xFF]++;
        double entropy = 0.0;
        for (int c : counts) {
            if (c == 0) continue;
            double p = (double) c / length;
            entropy -= p * (Math.log(p) / Math.log(2));
        }
        return entropy;
    }
}

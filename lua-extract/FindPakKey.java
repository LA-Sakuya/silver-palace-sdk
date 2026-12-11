// Hunt the UE pak FAES key: (1) list UE encryption/pak anchor strings and their xrefs, (2) scan
// defined strings for a 44-char base64 blob (== 32 raw bytes, how UE games usually embed the key)
// and report any with xrefs. Headless postScript, Ghidra 11.3.2.
import ghidra.app.script.GhidraScript;
import ghidra.program.model.address.Address;
import ghidra.program.model.data.StringDataInstance;
import ghidra.program.model.listing.Data;
import ghidra.program.model.listing.DataIterator;
import ghidra.program.model.listing.Function;
import ghidra.program.model.symbol.Reference;

public class FindPakKey extends GhidraScript {
    private boolean isBase64Key(String s) {
        if (s.length() != 44) return false;
        if (s.charAt(43) != '=') return false;
        for (int i = 0; i < 43; i++) {
            char c = s.charAt(i);
            boolean ok = (c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') ||
                         (c >= '0' && c <= '9') || c == '+' || c == '/';
            if (!ok) return false;
        }
        return true;
    }

    private void printXrefs(Address addr, String label) {
        println("  [" + label + "] " + addr);
        int n = 0;
        for (Reference r : getReferencesTo(addr)) {
            Function f = getFunctionContaining(r.getFromAddress());
            println("      xref from " + r.getFromAddress() +
                (f != null ? " in " + f.getName() + " @ " + f.getEntryPoint() : " (no function)"));
            if (++n >= 12) { println("      ..."); break; }
        }
        if (n == 0) println("      (no xrefs)");
    }

    @Override
    public void run() throws Exception {
        String[] anchors = {
            "EncryptionKeyGuid", "GetPakEncryptionKey", "PakEncryptionKey", "Registered encryption",
            "encryption key", "Encryption Key", "FAES", "Rijndael", "SigningPublicKey",
            "pakchunk0_ScriptRelease", "ScriptRelease", "Signing", "InvalidSignature"
        };
        println("######## anchor string xrefs ########");
        DataIterator it = currentProgram.getListing().getDefinedData(true);
        int base64hits = 0;
        java.util.ArrayList<Data> base64data = new java.util.ArrayList<>();
        while (it.hasNext()) {
            Data d = it.next();
            if (d == null) continue;
            StringDataInstance sdi = StringDataInstance.getStringDataInstance(d);
            String s = sdi != null ? sdi.getStringValue() : null;
            if (s == null || s.isEmpty()) continue;
            for (String a : anchors) {
                if (s.contains(a)) {
                    println("[str] \"" + (s.length() > 60 ? s.substring(0, 60) + "..." : s) + "\"");
                    printXrefs(d.getAddress(), "anchor");
                    break;
                }
            }
            if (isBase64Key(s)) { base64data.add(d); base64hits++; }
        }
        println("######## base64-key-shaped strings (44 chars, trailing =): " + base64hits + " ########");
        for (Data d : base64data) {
            StringDataInstance sdi = StringDataInstance.getStringDataInstance(d);
            println("[b64] \"" + sdi.getStringValue() + "\"");
            printXrefs(d.getAddress(), "b64");
        }
    }
}

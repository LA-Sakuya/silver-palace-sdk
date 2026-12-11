// project: basilica (lua-extract), Ghidra headless post-script.
// Pin down luaL_loadbufferx + lua_load. luaL_loadfilex = FUN_148d62770 (uses "=stdin"); it calls
// lua_load. luaL_loadbufferx is the adjacent tiny wrapper that also calls lua_load. Decompile the
// auxlib cluster around luaL_loadfilex and print each function's RVA + 24-byte entry signature.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;

public class FindLoadbuffer extends GhidraScript {
    long imagebase;
    DecompInterface dec;

    String rva(Address a){ return String.format("RVA=0x%x", a.getOffset()-imagebase); }
    String sig(Address e) throws Exception {
        byte[] b=new byte[24]; currentProgram.getMemory().getBytes(e,b);
        StringBuilder s=new StringBuilder(); for(byte x:b) s.append(String.format("%02X ",x&0xff));
        return s.toString().trim();
    }
    void decompile(Address entry, String label) {
        Function f=getFunctionContaining(entry);
        if(f==null){ println("  ["+label+"] no function at "+entry); return; }
        println("\n---- "+label+" "+f.getName()+" @ "+f.getEntryPoint()+"  "+rva(f.getEntryPoint())+" ----");
        try { println("  sig: "+sig(f.getEntryPoint())); } catch(Exception e){}
        DecompileResults r=dec.decompileFunction(f,60,monitor);
        if(r!=null && r.getDecompiledFunction()!=null){
            String c=r.getDecompiledFunction().getC();
            if(c.length()>2600) c=c.substring(0,2600)+"...<trunc>";
            println(c);
        }
    }
    @Override protected void run() throws Exception {
        imagebase=currentProgram.getImageBase().getOffset();
        dec=new DecompInterface(); dec.openProgram(currentProgram);
        println("imagebase=0x"+Long.toHexString(imagebase));

        // decompile luaL_loadfilex -> reveals lua_load callee
        decompile(getAddressFactory().getDefaultAddressSpace().getAddress(0x148d62770L), "luaL_loadfilex");

        // list + decompile every function whose entry is in the auxlib load cluster
        Listing lst=currentProgram.getListing();
        Address lo=getAddressFactory().getDefaultAddressSpace().getAddress(0x148d62400L);
        Address hi=getAddressFactory().getDefaultAddressSpace().getAddress(0x148d62b30L);
        FunctionIterator it=lst.getFunctions(lo,true);
        while(it.hasNext()){
            Function f=it.next();
            if(f.getEntryPoint().compareTo(hi)>0) break;
            decompile(f.getEntryPoint(), "cluster");
        }
        println("\n[done]");
    }
}

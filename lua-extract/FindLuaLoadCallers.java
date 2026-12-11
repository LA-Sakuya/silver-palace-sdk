// project: basilica (lua-extract), Ghidra headless post-script.
// lua_load = FUN_148d5cf90. Decompile every caller; luaL_loadbufferx is the tiny wrapper that
// stores (buff,size) into a 16-byte struct and calls lua_load with the getS reader.
import ghidra.app.script.GhidraScript;
import ghidra.app.decompiler.*;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Reference;
import java.util.*;

public class FindLuaLoadCallers extends GhidraScript {
    long imagebase;
    @Override protected void run() throws Exception {
        imagebase=currentProgram.getImageBase().getOffset();
        DecompInterface dec=new DecompInterface(); dec.openProgram(currentProgram);
        Address luaLoad=getAddressFactory().getDefaultAddressSpace().getAddress(0x148d5cf90L);
        println("lua_load = "+luaLoad+"  RVA=0x"+Long.toHexString(0x148d5cf90L-imagebase));
        Set<Function> seen=new LinkedHashSet<>();
        for(Reference r: getReferencesTo(luaLoad)){
            Function f=getFunctionContaining(r.getFromAddress());
            if(f!=null) seen.add(f);
        }
        println("callers: "+seen.size());
        for(Function f: seen){
            byte[] b=new byte[20]; currentProgram.getMemory().getBytes(f.getEntryPoint(),b);
            StringBuilder s=new StringBuilder(); for(byte x:b) s.append(String.format("%02X ",x&0xff));
            println("\n==== "+f.getName()+" @ "+f.getEntryPoint()+"  RVA=0x"+Long.toHexString(f.getEntryPoint().getOffset()-imagebase)+" ====");
            println("  sig: "+s.toString().trim());
            DecompileResults dr=dec.decompileFunction(f,60,monitor);
            if(dr!=null&&dr.getDecompiledFunction()!=null){
                String c=dr.getDecompiledFunction().getC();
                if(c.length()>1600) c=c.substring(0,1600)+"...<trunc>";
                println(c);
            }
        }
        println("\n[done]");
    }
}

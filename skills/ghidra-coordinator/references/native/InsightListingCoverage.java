import com.google.gson.*;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.util.GhidraProgramUtilities;
import java.util.*;

/**
 * What the stored Listing of a program covers (#213). Listing-based reads (instruction search, xrefs, defined strings,
 * function bodies) see only what Ghidra defined: an import without analysis has almost no instructions, so an empty
 * answer there is not evidence of absence. The state comes from Ghidra: its Analyzed flag, the record a prepare step
 * stored in the program options, the instruction count and the executable bytes.
 */
final class InsightListingCoverage {
    static final String OPTIONS="Insight",PREPARED="Prepared listing";
    private InsightListingCoverage(){}

    /** The record of `analysis prepare`, or null. It travels with the program to every session through merge. */
    static JsonObject prepared(Program program){
        String text=program.getOptions(OPTIONS).getString(PREPARED,null);
        if(text==null||text.isEmpty())return null;
        try{return JsonParser.parseString(text).getAsJsonObject();}catch(RuntimeException unreadable){return null;}
    }
    static long executableBytes(Program program){
        long total=0;for(MemoryBlock block:program.getMemory().getBlocks())if(block.isExecute()&&block.isInitialized())total+=block.getSize();return total;
    }
    /** O(1) reads: safe on every search. `sparse` = neither analyzed nor prepared. */
    static Map<String,Object> state(Program program){
        boolean analyzed=GhidraProgramUtilities.isAnalyzed(program);JsonObject prepared=prepared(program);
        var out=new LinkedHashMap<String,Object>();
        out.put("state",prepared!=null?"prepared":analyzed?"analyzed":"sparse");
        out.put("analyzed",analyzed);
        out.put("instructions",program.getListing().getNumInstructions());
        out.put("executable_bytes",executableBytes(program));
        if(prepared!=null){
            var record=new LinkedHashMap<String,Object>();
            for(String key:List.of("ranges","excluded","at","analysis"))if(prepared.has(key))record.put(key,new Gson().fromJson(prepared.get(key),Object.class));
            out.put("prepared",record);
        }
        return out;
    }
    static boolean sparse(Program program){return "sparse".equals(state(program).get("state"));}

    /** One x64 RUNTIME_FUNCTION of the exception directory; `chained` entries are fragments of another function. */
    record RuntimeFunction(Address begin,Address end,boolean chained) {}
    /**
     * The exception directory (.pdata) read from the mapped PE header at the image base, as a dump keeps it. Empty when
     * the program has no mapped PE32+ header or directory. Every entry is bounds-checked against initialized memory.
     */
    static List<RuntimeFunction> exceptionDirectory(Program program){
        List<RuntimeFunction> out=new ArrayList<>();Memory memory=program.getMemory();Address base=program.getImageBase();
        try{
            if(memory.getShort(base)!=0x5a4d)return out;
            Address nt=base.add(Integer.toUnsignedLong(memory.getInt(base.add(0x3c))));
            if(memory.getInt(nt)!=0x00004550||(memory.getShort(nt.add(0x18))&0xffff)!=0x20b)return out;
            Address directory=nt.add(0x18+0x70+3*8);
            long rva=Integer.toUnsignedLong(memory.getInt(directory)),size=Integer.toUnsignedLong(memory.getInt(directory.add(4)));
            if(rva==0||size<12)return out;
            Address table=base.add(rva);
            for(long offset=0;offset+12<=size;offset+=12){
                Address row=table.add(offset);
                long begin=Integer.toUnsignedLong(memory.getInt(row)),end=Integer.toUnsignedLong(memory.getInt(row.add(4))),unwind=Integer.toUnsignedLong(memory.getInt(row.add(8)));
                if(begin==0&&end==0)continue;
                if(end<=begin)continue;
                // UNWIND_INFO flags are the top five bits of its first byte; UNW_FLAG_CHAININFO (4) marks a fragment.
                // An odd unwind address points at another RUNTIME_FUNCTION (a shared, chained entry).
                boolean chained=(unwind&1)!=0;
                if(!chained&&unwind!=0){try{chained=((memory.getByte(base.add(unwind))&0xff)>>3&4)!=0;}catch(MemoryAccessException|AddressOutOfBoundsException ignored){}}
                out.add(new RuntimeFunction(base.add(begin),base.add(end-1),chained));
            }
        }catch(MemoryAccessException|AddressOutOfBoundsException absent){/* No mapped header or directory: no entries. */}
        return out;
    }

    /** Per memory block: what the Listing defines there and how many exception-directory entries begin in it. */
    static List<Object> blocks(Program program,List<RuntimeFunction> entries){
        List<Object> out=new ArrayList<>();Listing listing=program.getListing();FunctionManager functions=program.getFunctionManager();
        for(MemoryBlock block:program.getMemory().getBlocks()){
            AddressSet range=new AddressSet(block.getStart(),block.getEnd());
            long instructions=0,instructionBytes=0;
            if(block.isExecute())for(Instruction instruction:listing.getInstructions(range,true)){instructions++;instructionBytes+=instruction.getLength();}
            int count=0,degenerate=0;
            for(Function function:functions.getFunctions(range,true)){count++;if(degenerate(program,function))degenerate++;}
            int pdata=0,chained=0;
            for(RuntimeFunction entry:entries)if(range.contains(entry.begin())){if(entry.chained())chained++;else pdata++;}
            var row=new LinkedHashMap<String,Object>();
            row.put("name",block.getName());row.put("start",block.getStart().toString());row.put("end",block.getEnd().toString());row.put("size",block.getSize());
            row.put("permissions",(block.isRead()?"r":"-")+(block.isWrite()?"w":"-")+(block.isExecute()?"x":"-"));row.put("initialized",block.isInitialized());
            if(block.isExecute()){row.put("instructions",instructions);row.put("instruction_bytes",instructionBytes);}
            row.put("functions",count);row.put("degenerate_functions",degenerate);
            row.put("pdata_functions",pdata);row.put("pdata_chained",chained);
            out.add(row);
        }
        return out;
    }
    /** A function whose stored body is one address or whose entry has no instruction: Listing reads see nothing of it. */
    static boolean degenerate(Program program,Function function){
        return function.getBody().getNumAddresses()<=1||program.getListing().getInstructionAt(function.getEntryPoint())==null;
    }
    static int degenerateFunctions(Program program){
        int count=0;for(Function function:program.getFunctionManager().getFunctions(true))if(degenerate(program,function))count++;return count;
    }
}

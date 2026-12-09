import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.util.GhidraProgramUtilities;
import java.util.*;

/**
 * What the stored Listing of a program covers (#213), as Ghidra records it. Listing-based reads (instruction search,
 * xrefs, defined strings, function bodies) see only what Ghidra defined: an import without analysis has almost no
 * instructions, so an empty answer there is not evidence of absence.
 */
final class InsightListingCoverage {
    private InsightListingCoverage(){}

    static long executableBytes(Program program){
        long total=0;for(MemoryBlock block:program.getMemory().getBlocks())if(block.isExecute()&&block.isInitialized())total+=block.getSize();return total;
    }
    /** O(1) reads, safe on every search: Ghidra's Analyzed flag, the instruction count and the executable bytes. */
    static Map<String,Object> state(Program program){
        boolean analyzed=GhidraProgramUtilities.isAnalyzed(program);
        var out=new LinkedHashMap<String,Object>();
        out.put("state",analyzed?"analyzed":"sparse");
        out.put("analyzed",analyzed);
        out.put("instructions",program.getListing().getNumInstructions());
        out.put("executable_bytes",executableBytes(program));
        return out;
    }
    /** Per memory block: what the Listing defines there. */
    static List<Object> blocks(Program program){
        List<Object> out=new ArrayList<>();Listing listing=program.getListing();FunctionManager functions=program.getFunctionManager();
        for(MemoryBlock block:program.getMemory().getBlocks()){
            AddressSet range=new AddressSet(block.getStart(),block.getEnd());
            long instructions=0,instructionBytes=0;
            if(block.isExecute())for(Instruction instruction:listing.getInstructions(range,true)){instructions++;instructionBytes+=instruction.getLength();}
            int count=0,degenerate=0;
            for(Function function:functions.getFunctions(range,true)){count++;if(degenerate(program,function))degenerate++;}
            var row=new LinkedHashMap<String,Object>();
            row.put("name",block.getName());row.put("start",block.getStart().toString());row.put("end",block.getEnd().toString());row.put("size",block.getSize());
            row.put("permissions",(block.isRead()?"r":"-")+(block.isWrite()?"w":"-")+(block.isExecute()?"x":"-"));row.put("initialized",block.isInitialized());
            if(block.isExecute()){row.put("instructions",instructions);row.put("instruction_bytes",instructionBytes);}
            row.put("functions",count);row.put("degenerate_functions",degenerate);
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

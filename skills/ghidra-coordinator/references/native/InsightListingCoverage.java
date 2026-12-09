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
    /** Fewer instructions than one per this many executable bytes: the Listing defines almost none of the code. */
    static final long SPARSE_BYTES_PER_INSTRUCTION=64;
    /**
     * O(1) reads, safe on every search: Ghidra's Analyzed flag, the instruction count and the executable bytes. Imports
     * analyzed by earlier releases do not carry the flag, so a program without it is sparse only while its Listing holds
     * fewer than one instruction per SPARSE_BYTES_PER_INSTRUCTION executable bytes (x86 code averages about four bytes
     * per instruction); otherwise its state is `defined`.
     */
    static Map<String,Object> state(Program program){
        boolean analyzed=GhidraProgramUtilities.isAnalyzed(program);
        long instructions=program.getListing().getNumInstructions(),executable=executableBytes(program);
        var out=new LinkedHashMap<String,Object>();
        out.put("state",analyzed?"analyzed":instructions*SPARSE_BYTES_PER_INSTRUCTION<executable?"sparse":"defined");
        out.put("analyzed",analyzed);
        out.put("instructions",instructions);
        out.put("executable_bytes",executable);
        return out;
    }
    /** A function whose stored body is one address or whose entry has no instruction: Listing reads see nothing of it. */
    static boolean degenerate(Program program,Function function){
        return function.getBody().getNumAddresses()<=1||program.getListing().getInstructionAt(function.getEntryPoint())==null;
    }
}

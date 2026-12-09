import com.google.gson.*;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.util.GhidraProgramUtilities;
import java.util.*;

/**
 * Ghidra's auto-analysis of the whole program or of selected address ranges (#213), as the GUI analyzes a selection.
 * It runs inside the worker without the script time limit: a large code section takes minutes to hours. The result is
 * saved into the working copy; `ghidra merge` publishes it. The report states what the Listing now covers in the
 * selection and what Ghidra created outside it; deciding what to select is the caller's.
 */
final class InsightAnalyzeRanges {
    private InsightAnalyzeRanges(){}
    private static final int LARGEST_GAPS=20;

    /** A block name, or an inclusive `START-END` hexadecimal range. */
    static AddressSet resolve(Program program,String spec){
        var range=java.util.regex.Pattern.compile("(?i)^(?:0x)?([0-9a-f]+)-(?:0x)?([0-9a-f]+)$").matcher(spec.trim());
        if(range.matches()){
            AddressSpace space=program.getAddressFactory().getDefaultAddressSpace();
            Address start=space.getAddress(Long.parseUnsignedLong(range.group(1),16)),end=space.getAddress(Long.parseUnsignedLong(range.group(2),16));
            if(end.compareTo(start)<0)throw new InsightWcOps.Refusal("invalid","Range "+spec+" ends before it starts");
            AddressSet set=new AddressSet(start,end);
            if(!program.getMemory().intersects(set))throw new InsightWcOps.Refusal("invalid","Range "+spec+" is outside the program's memory");
            return set;
        }
        MemoryBlock block=program.getMemory().getBlock(spec);
        if(block==null)throw new InsightWcOps.Refusal("invalid","No memory block named "+spec+"; analysis coverage --blocks lists them, or give START-END");
        return new AddressSet(block.getStart(),block.getEnd());
    }
    static long instructions(Program program,AddressSetView set){long count=0;for(var ignored:program.getListing().getInstructions(set,true))count++;return count;}
    static List<String> strings(JsonObject q,String key){
        List<String> out=new ArrayList<>();if(q.has(key)&&q.get(key).isJsonArray())for(var value:q.getAsJsonArray(key))out.add(value.getAsString());return out;
    }
    static Map<String,Object> map(Object... values){var out=new LinkedHashMap<String,Object>();for(int i=0;i<values.length;i+=2)out.put((String)values[i],values[i+1]);return out;}
    static Map<String,Object> range(AddressRange range){return map("start",range.getMinAddress().toString(),"end",range.getMaxAddress().toString(),"bytes",range.getLength());}

    static Map<String,Object> analyze(Program program,JsonObject q)throws Exception {
        List<String> include=strings(q,"include"),exclude=strings(q,"exclude");
        AddressSetView memory=program.getMemory().getLoadedAndInitializedAddressSet();
        AddressSet selected=new AddressSet();
        if(include.isEmpty())selected.add(memory);else for(String spec:include)selected.add(resolve(program,spec));
        for(String spec:exclude)selected.delete(resolve(program,spec));
        AddressSetView set=selected.intersect(memory);
        if(set.isEmpty())throw new InsightWcOps.Refusal("invalid","The selected ranges contain no initialized memory");
        boolean whole=include.isEmpty()&&exclude.isEmpty();
        AddressSetView outside=memory.subtract(set);
        long before=instructions(program,set),outsideBefore=instructions(program,outside),started=System.nanoTime();
        InsightWcOps.phase("analyzing",map("bytes",set.getNumAddresses()));
        int tx=program.startTransaction("Insight analysis");
        ghidra.app.script.GhidraScriptUtil.acquireBundleHostReference();
        try{
            AutoAnalysisManager manager=AutoAnalysisManager.getAnalysisManager(program);manager.initializeOptions();
            manager.reAnalyzeAll(whole?null:set);manager.startAnalysis(InsightWcOps.MONITOR);
            GhidraProgramUtilities.markProgramAnalyzed(program);
        }finally{program.endTransaction(tx,true);ghidra.app.script.GhidraScriptUtil.releaseBundleHostReference();}
        long durationMs=(System.nanoTime()-started)/1_000_000;
        InsightWcOps.phase("analyzed",map("durationMs",durationMs));

        AddressSetView undefined=program.getListing().getUndefinedRanges(set,true,InsightWcOps.MONITOR);
        List<AddressRange> gaps=new ArrayList<>();for(AddressRange gap:undefined)gaps.add(gap);
        gaps.sort(Comparator.comparingLong(AddressRange::getLength).reversed());
        Map<String,Integer> errors=new TreeMap<>();
        for(var iterator=program.getBookmarkManager().getBookmarksIterator(BookmarkType.ERROR);iterator.hasNext();){
            Bookmark bookmark=iterator.next();if(set.contains(bookmark.getAddress()))errors.merge(bookmark.getCategory(),1,Integer::sum);
        }
        int functions=0,degenerate=0;
        for(Function function:program.getFunctionManager().getFunctions(set,true)){functions++;if(InsightListingCoverage.degenerate(program,function))degenerate++;}
        InsightWcOps.save(program,"Insight analysis");
        InsightWcOps.phase("saved",map());
        var out=new LinkedHashMap<String,Object>();
        out.put("selected",map("bytes",set.getNumAddresses(),"include",include,"exclude",exclude));
        out.put("instructions",map("before",before,"after",instructions(program,set)));
        out.put("functions",map("total",functions,"degenerate",degenerate));
        out.put("undefined",map("bytes",undefined.getNumAddresses(),"ranges",gaps.size(),"largest",gaps.subList(0,Math.min(LARGEST_GAPS,gaps.size())).stream().map(InsightAnalyzeRanges::range).toList()));
        out.put("errorBookmarks",errors);
        // Analyzers may follow flow out of the selection; this says how much code appeared there.
        out.put("outside",map("instructionsCreated",instructions(program,outside)-outsideBefore));
        out.put("durationMs",durationMs);
        return out;
    }
}

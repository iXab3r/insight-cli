import com.google.gson.*;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.program.model.address.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import ghidra.program.util.GhidraProgramUtilities;
import java.time.Instant;
import java.util.*;

/**
 * Prepares the Listing of selected executable ranges (#213), for imports without analysis and memory dumps of packed
 * or protected PE files: disassembly from known entries, function bodies, then Ghidra's auto-analysis on those ranges
 * only. Packer/loader sections named in `exclude` are left out. The result is saved into the working copy; `ghidra
 * merge` publishes it as a new version. Repeating it converges: Ghidra skips what is already defined.
 */
final class InsightPrepare {
    private InsightPrepare(){}
    private static final int LARGEST_GAPS=20,RECORDED_RANGES=64;

    /** A block name, or an inclusive `START-END` hexadecimal range. */
    static AddressSet resolve(Program program,String spec){
        var range=java.util.regex.Pattern.compile("(?i)^(?:0x)?([0-9a-f]+)-(?:0x)?([0-9a-f]+)$").matcher(spec.trim());
        if(range.matches()){
            Address start=program.getAddressFactory().getDefaultAddressSpace().getAddress(Long.parseUnsignedLong(range.group(1),16)),
                end=program.getAddressFactory().getDefaultAddressSpace().getAddress(Long.parseUnsignedLong(range.group(2),16));
            if(end.compareTo(start)<0)throw new InsightWcOps.Refusal("invalid","Range "+spec+" ends before it starts");
            AddressSet set=new AddressSet(start,end);
            if(!program.getMemory().intersects(set))throw new InsightWcOps.Refusal("invalid","Range "+spec+" is outside the program's memory");
            return set;
        }
        MemoryBlock block=program.getMemory().getBlock(spec);
        if(block==null)throw new InsightWcOps.Refusal("invalid","No memory block named "+spec+"; analysis coverage lists the blocks, or give START-END");
        return new AddressSet(block.getStart(),block.getEnd());
    }
    static AddressSet executable(Program program){
        AddressSet set=new AddressSet();for(MemoryBlock block:program.getMemory().getBlocks())if(block.isExecute()&&block.isInitialized())set.add(block.getStart(),block.getEnd());return set;
    }
    static long instructions(Program program,AddressSetView set){long count=0;for(var ignored:program.getListing().getInstructions(set,true))count++;return count;}
    static List<String> strings(JsonObject q,String key){
        List<String> out=new ArrayList<>();if(q.has(key)&&q.get(key).isJsonArray())for(var value:q.getAsJsonArray(key))out.add(value.getAsString());return out;
    }
    static Map<String,Object> map(Object... values){var out=new LinkedHashMap<String,Object>();for(int i=0;i<values.length;i+=2)out.put((String)values[i],values[i+1]);return out;}
    static List<Object> ranges(AddressSetView set,int limit){
        List<Object> out=new ArrayList<>();
        for(AddressRange range:set){if(out.size()>=limit)break;out.add(map("start",range.getMinAddress().toString(),"end",range.getMaxAddress().toString(),"bytes",range.getLength()));}
        return out;
    }

    static Map<String,Object> prepare(Program program,JsonObject q)throws Exception {
        List<String> include=strings(q,"include"),exclude=strings(q,"exclude");
        String analysis=q.has("analysis")?q.get("analysis").getAsString():"default";
        if(!analysis.equals("default")&&!analysis.equals("none"))throw new InsightWcOps.Refusal("invalid","analysis is default or none");
        AddressSet executable=executable(program),selected=new AddressSet();
        if(include.isEmpty())selected.add(executable);else for(String spec:include)selected.add(resolve(program,spec));
        for(String spec:exclude)selected.delete(resolve(program,spec));
        AddressSetView set=selected.intersect(program.getMemory().getLoadedAndInitializedAddressSet());
        if(set.isEmpty())throw new InsightWcOps.Refusal("invalid","The selected ranges contain no initialized memory");
        AddressSetView outside=executable.subtract(set);
        long before=instructions(program,set),outsideBefore=instructions(program,outside);

        // Seeds: exception-directory entries (x64 .pdata, kept by dumps), existing function entries (loaders create them
        // from .pdata without bodies) and external entry points. Chained entries are fragments: code, not functions.
        List<InsightListingCoverage.RuntimeFunction> directory=InsightListingCoverage.exceptionDirectory(program);
        AddressSet seeds=new AddressSet();Set<Address> entries=new LinkedHashSet<>();int pdata=0,chained=0,existing=0,external=0;
        for(var entry:directory){if(!set.contains(entry.begin()))continue;seeds.add(entry.begin());if(entry.chained())chained++;else{pdata++;entries.add(entry.begin());}}
        for(Function function:program.getFunctionManager().getFunctions(set,true)){seeds.add(function.getEntryPoint());existing++;}
        for(Address at:program.getSymbolTable().getExternalEntryPointIterator()){if(set.contains(at)){seeds.add(at);entries.add(at);external++;}}
        var seedCounts=map("pdataFunctions",pdata,"pdataChained",chained,"existingFunctions",existing,"externalEntries",external,"addresses",seeds.getNumAddresses());
        InsightWcOps.phase("seeds",seedCounts);

        long started=System.nanoTime();int created=0,fixed=0;Map<String,Object> analysisResult;
        int tx=program.startTransaction("Insight prepare");boolean commit=false;
        try{
            new DisassembleCommand(seeds,set,true).applyTo(program,InsightWcOps.MONITOR);
            InsightWcOps.phase("disassembled",map("instructions",instructions(program,set)));
            FunctionManager functions=program.getFunctionManager();Listing listing=program.getListing();
            for(Address at:entries)
                if(functions.getFunctionAt(at)==null&&listing.getInstructionAt(at)!=null&&new CreateFunctionCmd(at).applyTo(program,InsightWcOps.MONITOR))created++;
            fixed+=fixBodies(program,set);
            InsightWcOps.phase("functions",map("created",created,"bodiesFixed",fixed));
            if(analysis.equals("default")){
                long analysisStarted=System.nanoTime();
                InsightWcOps.phase("analyzing",map("bytes",set.getNumAddresses()));
                ghidra.app.script.GhidraScriptUtil.acquireBundleHostReference();
                try{
                    AutoAnalysisManager manager=AutoAnalysisManager.getAnalysisManager(program);manager.initializeOptions();
                    manager.reAnalyzeAll(set);manager.startAnalysis(InsightWcOps.MONITOR);
                }finally{ghidra.app.script.GhidraScriptUtil.releaseBundleHostReference();}
                fixed+=fixBodies(program,set);
                GhidraProgramUtilities.markProgramAnalyzed(program);
                analysisResult=map("mode","default","durationMs",(System.nanoTime()-analysisStarted)/1_000_000);
                InsightWcOps.phase("analyzed",analysisResult);
            }else analysisResult=map("mode","none");
            JsonObject record=new JsonObject();
            record.add("ranges",new Gson().toJsonTree(ranges(set,RECORDED_RANGES)));
            record.addProperty("range_count",ranges(set,Integer.MAX_VALUE).size());
            record.add("excluded",new Gson().toJsonTree(exclude));
            record.addProperty("analysis",analysis);
            record.addProperty("at",Instant.now().toString());
            program.getOptions(InsightListingCoverage.OPTIONS).setString(InsightListingCoverage.PREPARED,record.toString());
            commit=true;
        }finally{program.endTransaction(tx,commit);}

        // What the Listing now covers in the selection, and what it still leaves undefined there.
        AddressSetView undefined=program.getListing().getUndefinedRanges(set,true,InsightWcOps.MONITOR);
        List<AddressRange> gaps=new ArrayList<>();for(AddressRange range:undefined)gaps.add(range);
        gaps.sort(Comparator.comparingLong(AddressRange::getLength).reversed());
        List<Object> largest=new ArrayList<>();for(AddressRange range:gaps.subList(0,Math.min(LARGEST_GAPS,gaps.size())))largest.add(map("start",range.getMinAddress().toString(),"end",range.getMaxAddress().toString(),"bytes",range.getLength()));
        Map<String,Integer> errors=new TreeMap<>();
        for(var iterator=program.getBookmarkManager().getBookmarksIterator(BookmarkType.ERROR);iterator.hasNext();){
            Bookmark bookmark=iterator.next();if(set.contains(bookmark.getAddress()))errors.merge(bookmark.getCategory(),1,Integer::sum);
        }
        int functionsIn=0,degenerate=0;
        for(Function function:program.getFunctionManager().getFunctions(set,true)){functionsIn++;if(InsightListingCoverage.degenerate(program,function))degenerate++;}
        InsightWcOps.save(program,"Insight prepare");
        InsightWcOps.phase("saved",map());
        var out=new LinkedHashMap<String,Object>();
        out.put("selected",map("bytes",set.getNumAddresses(),"ranges",ranges(set,RECORDED_RANGES),"excluded",exclude));
        out.put("seeds",seedCounts);
        out.put("instructions",map("before",before,"after",instructions(program,set)));
        out.put("functions",map("total",functionsIn,"created",created,"bodiesFixed",fixed,"degenerate",degenerate));
        out.put("analysis",analysisResult);
        out.put("undefined",map("bytes",undefined.getNumAddresses(),"ranges",gaps.size(),"largest",largest));
        out.put("errorBookmarks",errors);
        // Ghidra's analyzers may still follow flow out of the selection; this says how much code appeared there.
        out.put("outside",map("instructionsCreated",instructions(program,outside)-outsideBefore));
        out.put("durationMs",(System.nanoTime()-started)/1_000_000);
        return out;
    }
    /** Function bodies of the selection that are one address while their entry is code: Ghidra recomputes them from flow. */
    static int fixBodies(Program program,AddressSetView set)throws Exception {
        int fixed=0;Listing listing=program.getListing();List<Function> functions=new ArrayList<>();
        for(Function function:program.getFunctionManager().getFunctions(set,true))functions.add(function);
        for(Function function:functions)
            if(function.getBody().getNumAddresses()<=1&&listing.getInstructionAt(function.getEntryPoint())!=null
                &&CreateFunctionCmd.fixupFunctionBody(program,function,InsightWcOps.MONITOR)&&function.getBody().getNumAddresses()>1)fixed++;
        return fixed;
    }
}

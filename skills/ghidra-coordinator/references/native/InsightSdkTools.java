package insight;

import com.google.gson.*;
import ghidra.app.decompiler.*;
import ghidra.app.plugin.assembler.Assemblers;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.pcode.*;
import ghidra.program.model.symbol.*;
import ghidra.program.util.*;
import ghidra.util.task.*;
import java.math.BigInteger;
import java.security.MessageDigest;
import java.util.*;

/** Selected typed SDK workflows. Each edit runs in one transaction; Ghidra's result is its outcome. */
public class InsightSdkTools {
    public static class Rejected extends Exception {
        public Rejected(Exception cause) {super("SDK transaction rolled back",cause);}
    }
    public static String text(JsonObject p, String key) {
        return p.has(key) && !p.get(key).isJsonNull() ? p.get(key).getAsString() : "";
    }
    static int integer(JsonObject p, String key, int fallback, int max) {
        int n=p.has(key)?p.get(key).getAsInt():fallback;
        if(n<1||n>max)throw new IllegalArgumentException("Invalid "+key+" bound");
        return n;
    }
    static Address at(Program program, String value) {
        Address address=program.getAddressFactory().getAddress(value);
        if(address==null)throw new IllegalArgumentException("Address is not in this program's address spaces");
        return address;
    }
    static byte[] hex(String value) {return HexFormat.of().parseHex(value);}
    static byte[] bytes(Program program, Address start, int size) throws Exception {
        byte[] bytes=new byte[size];
        if(program.getMemory().getBytes(start,bytes)!=size)throw new IllegalStateException("Incomplete memory range");
        return bytes;
    }
    static String hash(Program program, Address start, long size) throws Exception {
        if(size<1)throw new IllegalArgumentException("Memory verification size must be positive");
        MessageDigest hash=MessageDigest.getInstance("SHA-256");
        for(long offset=0;offset<size;){int count=(int)Math.min(65536,size-offset);hash.update(bytes(program,start.add(offset),count));offset+=count;}
        return HexFormat.of().formatHex(hash.digest());
    }
    static MemoryBlock block(Program program, String name) {
        // Ghidra's name lookup cache can retain a removed block until transaction completion.
        MemoryBlock block=Arrays.stream(program.getMemory().getBlocks()).filter(value->value.getName().equals(name)).findFirst().orElse(null);
        if(block==null)throw new IllegalArgumentException("Memory block does not exist");
        return block;
    }
    static Map<String,Object> blockLayout(MemoryBlock b) {
        Map<String,Object> row=new LinkedHashMap<>();
        row.put("name",b.getName());row.put("start",b.getStart().toString());row.put("end",b.getEnd().toString());
        row.put("size",b.getSize());row.put("initialized",b.isInitialized());row.put("overlay",b.isOverlay());
        row.put("read",b.isRead());row.put("write",b.isWrite());row.put("execute",b.isExecute());return row;
    }
    /** Layout and content digest: the input of the block edits' expect_sha256/size/start preconditions. */
    static Map<String,Object> blockState(Program program, MemoryBlock b) throws Exception {
        Map<String,Object> row=blockLayout(b);row.put("sha256",b.isInitialized()?hash(program,b.getStart(),b.getSize()):null);return row;
    }
    static void require(boolean condition, String message) {
        if(!condition)throw new IllegalStateException(message);
    }
    static Namespace namespace(Program program,String path) {
        Namespace current=program.getGlobalNamespace();
        if(path.isEmpty()||path.equals("Global"))return current;
        for(String name:path.split("::",-1)){
            if(name.isEmpty())throw new IllegalArgumentException("Invalid namespace path");
            current=program.getSymbolTable().getNamespace(name,current);
            if(current==null)throw new IllegalArgumentException("Namespace does not exist");
        }
        return current;
    }
    static Map<String,Object> namespaceState(Namespace value) {
        return Map.of("path",value.getName(true),"name",value.getName(),"kind",value.getSymbol().getSymbolType().toString(),
            "parent",value.getParentNamespace().isGlobal()?"":value.getParentNamespace().getName(true));
    }
    static ExternalLocation external(Program program,JsonObject p) {
        ExternalLocation value=program.getExternalManager().getUniqueExternalLocation(text(p,"library"),text(p,"label"));
        if(value==null)throw new IllegalArgumentException("External location is absent or ambiguous");return value;
    }
    static Map<String,Object> externalState(ExternalLocation value) {
        Map<String,Object> row=new LinkedHashMap<>();row.put("library",value.getLibraryName());row.put("label",value.getLabel());
        row.put("address",value.getAddress()==null?null:value.getAddress().toString());row.put("function",value.isFunction());
        row.put("symbol_address",value.getExternalSpaceAddress().toString());row.put("source",value.getSource().toString());return row;
    }
    static byte[] assembly(Program program,JsonObject p) throws Exception {
        var assembler=Assemblers.getAssembler(program);Address address=at(program,text(p,"address"));
        var output=new java.io.ByteArrayOutputStream();
        for(JsonElement row:p.getAsJsonArray("instructions")){byte[] value=assembler.assembleLine(address,row.getAsString());output.write(value);address=address.add(value.length);}
        if(output.size()>4096)throw new IllegalArgumentException("Assembly exceeds 4096 bytes");return output.toByteArray();
    }
    public static Object read(Program program,String operation,JsonObject p,TaskMonitor monitor) throws Exception {
        switch(operation) {
            case "block-state": return blockState(program,block(program,text(p,"name")));
            case "assembly-preview": {
                byte[] value=assembly(program,p);
                return Map.of("address",at(program,text(p,"address")).toString(),"bytes_hex",HexFormat.of().formatHex(value),
                    "size",value.length,"language",program.getLanguageID().toString(),"context_aware",true);
            }
            case "context-read": {
                Register register=program.getRegister(text(p,"register"));
                if(register==null)throw new IllegalArgumentException("Unknown processor register");
                Address start=at(program,text(p,"address")),end=p.has("end_address")?at(program,text(p,"end_address")):start;
                if(!start.getAddressSpace().equals(end.getAddressSpace())||start.compareTo(end)>0)throw new IllegalArgumentException("Invalid context range");
                List<Object> rows=new ArrayList<>();var ranges=program.getProgramContext().getRegisterValueAddressRanges(register,start,end);
                while(ranges.hasNext()){AddressRange range=ranges.next();var value=program.getProgramContext().getRegisterValue(register,range.getMinAddress());
                    var explicit=program.getProgramContext().getNonDefaultValue(register,range.getMinAddress());
                    rows.add(Map.of("start",range.getMinAddress().toString(),"end",range.getMaxAddress().toString(),"known",value.hasValue(),"explicit",explicit!=null&&explicit.hasAnyValue(),
                        "value","0x"+value.getUnsignedValueIgnoreMask().toString(16),"mask","0x"+value.getValueMask().toString(16)));}
                return Map.of("register",register.getName(),"bits",register.getBitLength(),"ranges",rows,"complete",true);
            }
            case "namespace-list": {
                Namespace parent=namespace(program,text(p,"parent"));var iter=program.getSymbolTable().getSymbols(parent);
                int visited=0;List<Object> rows=new ArrayList<>();
                while(iter.hasNext()){monitor.checkCancelled();Symbol symbol=iter.next();visited++;
                    if(symbol.getSymbolType()==SymbolType.NAMESPACE||symbol.getSymbolType()==SymbolType.CLASS)rows.add(namespaceState((Namespace)symbol.getObject()));}
                return Map.of("items",rows,"visited",visited,"complete",!iter.hasNext());
            }
            case "external-list": {
                var manager=program.getExternalManager();List<Object> rows=new ArrayList<>();
                String library=text(p,"library");
                if(library.isEmpty()){String[] names=manager.getExternalLibraryNames();for(int i=0;i<names.length;i++){
                    Map<String,Object> row=new LinkedHashMap<>();row.put("name",names[i]);row.put("path",manager.getExternalLibraryPath(names[i]));rows.add(row);}
                    return Map.of("items",rows,"complete",true);}
                var iter=manager.getExternalLocations(library);while(iter.hasNext()){monitor.checkCancelled();rows.add(externalState(iter.next()));}
                return Map.of("items",rows,"complete",!iter.hasNext());
            }
            case "decompiler-ir": return decompile(program,p,monitor);
            case "type-layout": return InsightSdkTypes.layout(program.getDataTypeManager().getDataType(text(p,"path")));
            default: throw new IllegalArgumentException("Unknown typed SDK read");
        }
    }
    /** Runs one typed edit in its own transaction and returns a summary of the effect; Ghidra's result is the outcome. */
    public static Object mutate(Program program,String operation,JsonObject p,TaskMonitor monitor) throws Exception {
        int transaction=program.startTransaction("insight "+operation);boolean committed=false,closed=false;
        try {
            var memory=program.getMemory();var symbols=program.getSymbolTable();var externals=program.getExternalManager();
            Object effect;
            switch(operation) {
                case "type-structure": case "type-settings": case "type-archive-import":effect=InsightSdkTypes.edit(program,operation,p,monitor);break;
                case "patch-bytes": case "assemble": {
                    Address start=at(program,text(p,"address"));byte[] expected=hex(text(p,"expect_hex"));
                    byte[] desired=operation.equals("assemble")?assembly(program,p):hex(text(p,"bytes_hex"));
                    if(expected.length!=desired.length)throw new IllegalArgumentException("Expected and replacement lengths must match");
                    require(Arrays.equals(bytes(program,start,expected.length),expected),"Memory byte precondition changed");
                    program.getListing().clearCodeUnits(start,start.add(desired.length-1),false,monitor);memory.setBytes(start,desired);
                    effect=Map.of("address",start.toString(),"bytes_hex",HexFormat.of().formatHex(desired),"size",desired.length);break;
                }
                case "split-block": {
                    MemoryBlock original=block(program,text(p,"name"));require(hash(program,original.getStart(),original.getSize()).equals(text(p,"expect_sha256")),"Block content precondition changed");
                    require(original.getStart().equals(at(program,text(p,"expect_start")))&&original.getSize()==p.get("expect_size").getAsLong(),"Block layout precondition changed");
                    Address split=at(program,text(p,"split_address"));memory.split(original,split);MemoryBlock second=memory.getBlock(split);second.setName(text(p,"new_name"));
                    effect=Map.of("first",blockLayout(memory.getBlock(original.getStart())),"second",blockLayout(second));break;
                }
                case "move-block": {
                    MemoryBlock original=block(program,text(p,"name"));require(hash(program,original.getStart(),original.getSize()).equals(text(p,"expect_sha256")),"Block content precondition changed");
                    require(original.getStart().equals(at(program,text(p,"expect_start")))&&original.getSize()==p.get("expect_size").getAsLong(),"Block layout precondition changed");
                    Address destination=at(program,text(p,"address"));memory.moveBlock(original,destination,monitor);effect=blockLayout(memory.getBlock(destination));break;
                }
                case "join-blocks": {
                    MemoryBlock first=block(program,text(p,"name")),second=block(program,text(p,"second_name"));
                    require(first.getSize()==p.get("expect_size").getAsLong()&&second.getSize()==p.get("second_size").getAsLong(),"Block sizes changed");
                    require(first.getEnd().next().equals(second.getStart()),"Blocks must be adjacent in the declared order");
                    require(hash(program,first.getStart(),first.getSize()).equals(text(p,"expect_sha256"))&&hash(program,second.getStart(),second.getSize()).equals(text(p,"second_sha256")),"Block contents changed");
                    effect=blockLayout(memory.join(first,second));break;
                }
                case "context-set": case "context-clear": {
                    Register register=program.getRegister(text(p,"register"));if(register==null)throw new IllegalArgumentException("Unknown processor register");
                    Address start=at(program,text(p,"address")),end=at(program,text(p,"end_address"));
                    if(operation.equals("context-set"))program.getProgramContext().setValue(register,start,end,new BigInteger(text(p,"value").replaceFirst("^0x",""),16));
                    else program.getProgramContext().remove(start,end,register);
                    effect=Map.of("register",register.getName(),"start",start.toString(),"end",end.toString());break;
                }
                case "namespace-create": {
                    Namespace parent=namespace(program,text(p,"parent"));
                    effect=namespaceState(p.has("class")&&p.get("class").getAsBoolean()?symbols.createClass(parent,text(p,"name"),SourceType.USER_DEFINED):symbols.createNameSpace(parent,text(p,"name"),SourceType.USER_DEFINED));break;
                }
                case "namespace-update": {
                    Namespace value=namespace(program,text(p,"path"));require(!value.isGlobal()&&!value.isExternal()&&!value.getSymbol().getSymbolType().equals(SymbolType.FUNCTION),"Only ordinary namespaces/classes can be edited");
                    value.getSymbol().setNameAndNamespace(text(p,"new_name"),namespace(program,text(p,"parent")),SourceType.USER_DEFINED);effect=namespaceState(value);break;
                }
                case "namespace-delete": {
                    Namespace value=namespace(program,text(p,"path"));require(!value.isGlobal()&&!value.isExternal()&&!value.getSymbol().getSymbolType().equals(SymbolType.FUNCTION),"Only ordinary namespaces/classes can be deleted");
                    require(!symbols.getSymbols(value).hasNext(),"Namespace must be empty");require(value.getSymbol().delete(),"Namespace deletion was refused");effect=Map.of("deleted",true);break;
                }
                case "library-create": externals.addExternalLibraryName(text(p,"name"),SourceType.USER_DEFINED);effect=Map.of("name",text(p,"name"));break;
                case "library-update": {
                    require(externals.contains(text(p,"name")),"External library does not exist");
                    String name=p.has("new_name")?text(p,"new_name"):text(p,"name");
                    if(p.has("new_name"))externals.updateExternalLibraryName(text(p,"name"),name,SourceType.USER_DEFINED);
                    if(p.has("path"))externals.setExternalPath(name,text(p,"path"),true);
                    effect=Map.of("name",name,"path",Objects.toString(externals.getExternalLibraryPath(name),""));break;
                }
                case "library-delete": require(externals.removeExternalLibrary(text(p,"name")),"Library is absent or still contains external locations");effect=Map.of("deleted",true);break;
                case "external-create": {
                    require(externals.contains(text(p,"library")),"Create the explicit external library first");
                    require(externals.getExternalLocations(text(p,"library"),text(p,"label")).isEmpty(),"External label already exists");
                    Address address=p.has("address")?at(program,text(p,"address")):null;
                    effect=externalState(p.has("function")&&p.get("function").getAsBoolean()?externals.addExtFunction(text(p,"library"),text(p,"label"),address,SourceType.USER_DEFINED):externals.addExtLocation(text(p,"library"),text(p,"label"),address,SourceType.USER_DEFINED));break;
                }
                case "external-update": {
                    ExternalLocation value=external(program,p);value.setLocation(text(p,"new_label"),p.has("address")?at(program,text(p,"address")):value.getAddress(),SourceType.USER_DEFINED);effect=externalState(value);break;
                }
                case "external-delete": {
                    ExternalLocation value=external(program,p);Address address=value.getExternalSpaceAddress();
                    require(!program.getReferenceManager().hasReferencesTo(address),"External location has retained references");
                    if(value.isFunction())program.getFunctionManager().removeFunction(address);
                    Symbol remaining=symbols.getPrimarySymbol(address);
                    if(remaining!=null)require(remaining.delete(),"External location deletion was refused");effect=Map.of("deleted",true);break;
                }
                default: throw new IllegalArgumentException("Unknown typed SDK edit");
            }
            committed=true;return Map.of("success",true,"effect",effect);
        } catch(Exception failure) {
            // A rejection receipt is emitted only after native rollback returned successfully.
            closed=true;program.endTransaction(transaction,false);throw new Rejected(failure);
        } finally {if(!closed)program.endTransaction(transaction,committed);}
    }
    static Map<String,Object> varnode(Varnode value) {
        return Map.of("space",value.getAddress().getAddressSpace().getName(),"offset","0x"+Long.toUnsignedString(value.getOffset(),16),"size",value.getSize(),"unique_id",value instanceof VarnodeAST ast?ast.getUniqueId():-1);
    }
    static Object decompile(Program program,JsonObject p,TaskMonitor monitor) throws Exception {
        Function function=program.getFunctionManager().getFunctionAt(at(program,text(p,"address")));
        if(function==null)throw new IllegalArgumentException("No function starts at this address");
        String style=p.has("simplification")?text(p,"simplification"):"decompile";
        if(!List.of("decompile","normalize","firstpass","register","paramid").contains(style))throw new IllegalArgumentException("Unknown simplification style");
        DecompInterface decompiler=new DecompInterface();
        try {
            DecompileOptions options=new DecompileOptions();options.grabFromProgram(program);
            if(p.has("options")){JsonObject values=p.getAsJsonObject("options");for(String key:values.keySet()){
                switch(key){case "eliminate_unreachable":options.setEliminateUnreachable(values.get(key).getAsBoolean());break;
                    case "respect_read_only":options.setRespectReadOnly(values.get(key).getAsBoolean());break;
                    case "infer_constant_pointers":options.setInferConstantPointers(values.get(key).getAsBoolean());break;
                    case "split_structures":options.setSplitStructures(values.get(key).getAsBoolean());break;
                    case "split_arrays":options.setSplitArrays(values.get(key).getAsBoolean());break;
                    default:throw new IllegalArgumentException("Unknown decompiler option");}}}
            decompiler.setOptions(options);decompiler.setSimplificationStyle(style);decompiler.toggleSyntaxTree(true);
            decompiler.toggleCCode(p.has("c_code")&&p.get("c_code").getAsBoolean());
            require(decompiler.openProgram(program),"Decompiler could not open the program");
            DecompileResults result=decompiler.decompileFunction(function,0,monitor);
            if(!result.decompileCompleted())return Map.of("completed",false,"timed_out",result.isTimedOut(),"diagnostic",result.getErrorMessage(),"operations",List.of());
            HighFunction high=result.getHighFunction();List<Object> rows=new ArrayList<>();var iter=high.getPcodeOps();
            while(iter.hasNext()){monitor.checkCancelled();PcodeOpAST op=iter.next();List<Object> inputs=new ArrayList<>();for(Varnode input:op.getInputs())inputs.add(varnode(input));
                Map<String,Object> row=new LinkedHashMap<>();row.put("opcode",op.getMnemonic());row.put("address",op.getSeqnum().getTarget().toString());row.put("order",op.getSeqnum().getTime());
                row.put("block",op.getParent().getIndex());row.put("inputs",inputs);row.put("output",op.getOutput()==null?null:varnode(op.getOutput()));rows.add(row);}
            Map<String,Object> out=new LinkedHashMap<>();out.put("completed",true);out.put("operations",rows);out.put("ir_complete",true);out.put("simplification",style);
            out.put("language",program.getLanguageID().toString());out.put("address",function.getEntryPoint().toString());out.put("diagnostic",result.getErrorMessage());
            if(p.has("c_code")&&p.get("c_code").getAsBoolean()){out.put("c_code",result.getDecompiledFunction().getC());out.put("c_complete",true);}
            return out;
        } finally {decompiler.dispose();}
    }
    private static void change(List<Object> changes,Address at,String field,String before,String after){
        if(Objects.equals(before,after))return;
        Map<String,Object> row=new LinkedHashMap<>();row.put("address",at.toString());row.put("field",field);row.put("before",before);row.put("after",after);changes.add(row);
    }
    /** Addresses this checkout changed since its version: Ghidra's change set, plus the addresses of changed and added symbols. */
    private static AddressSet changed(Program copy,Program base){
        ProgramChangeSet changes=copy.getChanges();AddressSet set=new AddressSet(changes.getAddressSet());
        for(long[] ids:List.of(changes.getSymbolChanges(),changes.getSymbolAdditions()))for(long id:ids){
            Symbol s=copy.getSymbolTable().getSymbol(id);if(s==null)s=base.getSymbolTable().getSymbol(id);
            if(s!=null&&s.getAddress().isMemoryAddress())set.add(s.getAddress());
        }
        return set;
    }
    public static Object compare(Program first,Program second,JsonObject p,TaskMonitor monitor) throws Exception {
        Map<String,Integer> categories=new LinkedHashMap<>();categories.put("bytes",ProgramDiffFilter.BYTE_DIFFS);categories.put("code_units",ProgramDiffFilter.CODE_UNIT_DIFFS);
        categories.put("comments",ProgramDiffFilter.COMMENT_DIFFS);categories.put("symbols",ProgramDiffFilter.SYMBOL_DIFFS);categories.put("functions",ProgramDiffFilter.FUNCTION_DIFFS);
        categories.put("references",ProgramDiffFilter.REFERENCE_DIFFS);categories.put("context",ProgramDiffFilter.PROGRAM_CONTEXT_DIFFS);categories.put("properties",ProgramDiffFilter.USER_DEFINED_DIFFS);
        JsonArray requested=p.has("categories")?p.getAsJsonArray("categories"):new Gson().toJsonTree(List.copyOf(categories.keySet())).getAsJsonArray();
        if(requested.isEmpty()||requested.size()>categories.size())throw new IllegalArgumentException("Select 1–8 diff categories");
        List<Object> rows=new ArrayList<>();
        // Against the base version only what this checkout changed can differ: Ghidra's own change set bounds the diff, so a
        // large program is not compared address by address (a whole-program diff of a big target outlasts the 300 s helper limit).
        ProgramDiff diff=p.has("base_version")?new ProgramDiff(first,second,changed(first,second)):new ProgramDiff(first,second);
        for(JsonElement item:requested){String category=item.getAsString();Integer filter=categories.get(category);if(filter==null)throw new IllegalArgumentException("Unknown diff category");
            AddressSetView differences=diff.getDifferences(new ProgramDiffFilter(filter),monitor);List<Object> ranges=new ArrayList<>();
            for(AddressRange range:differences.getAddressRanges())ranges.add(Map.of("start",range.getMinAddress().toString(),"end",range.getMaxAddress().toString(),"length",Long.toUnsignedString(range.getLength())));
            Map<String,Object> row=new LinkedHashMap<>();row.put("category",category);row.put("ranges",ranges);row.put("complete",true);
            // What changed, not only where: `before` is the base version (or the other context), `after` this working copy.
            if(category.equals("comments")||category.equals("symbols")||category.equals("functions")){
                List<Object> changes=new ArrayList<>();boolean more=false;
                for(Address a:differences.getAddresses(true)){
                    if(changes.size()>=200){more=true;break;}monitor.checkCancelled();
                    if(category.equals("comments"))for(CommentType kind:CommentType.values())
                        change(changes,a,kind.name().toLowerCase(Locale.ROOT),second.getListing().getComment(kind,a),first.getListing().getComment(kind,a));
                    else if(category.equals("symbols")){Symbol was=second.getSymbolTable().getPrimarySymbol(a),now=first.getSymbolTable().getPrimarySymbol(a);
                        change(changes,a,"name",was==null?null:was.getName(true),now==null?null:now.getName(true));}
                    else{Function was=second.getFunctionManager().getFunctionAt(a),now=first.getFunctionManager().getFunctionAt(a);
                        change(changes,a,"signature",was==null?null:was.getPrototypeString(false,false),now==null?null:now.getPrototypeString(false,false));}
                }
                row.put("changes",changes);if(more)row.put("changes_truncated",true);
            }
            rows.add(row);}
        return Map.of("algorithm","ghidra.ProgramDiff","categories",rows,"complete",true,"read_only",true,
            "memory_only_first",first.getMemory().subtract(second.getMemory()).toString(),"memory_only_second",second.getMemory().subtract(first.getMemory()).toString());
    }
}

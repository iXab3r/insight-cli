import com.google.gson.*;
import ghidra.app.cmd.disassemble.DisassembleCommand;
import ghidra.app.cmd.function.CreateFunctionCmd;
import ghidra.app.plugin.core.analysis.AutoAnalysisManager;
import ghidra.app.util.PseudoInstruction;
import ghidra.framework.data.DefaultProjectData;
import ghidra.framework.model.*;
import ghidra.program.database.ProgramDB;
import ghidra.program.disassemble.DisassemblerContextImpl;
import ghidra.program.model.address.*;
import ghidra.program.model.data.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.*;
import ghidra.program.model.mem.*;
import ghidra.program.model.symbol.*;
import ghidra.program.model.util.CodeUnitInsertionException;
import ghidra.program.util.GhidraProgramUtilities;
import java.nio.file.*;
import java.util.*;

/**
 * Carries an analyzed program over to a raw import of its next build (#224), through Ghidra's program API. The address
 * map (InsightBuildMap) says what is the same code: it is copied with its references, bodies and variables. Changed and new
 * code is disassembled and analyzed, and nothing else is. Names, types and comments go to certain places only; everything
 * a person or an import wrote that has none is a row of the report.
 */
final class InsightDerive {
    private final ProgramDB o,n;private final JsonObject request;private final InsightVersionTracking.Progress monitor=new InsightVersionTracking.Progress();
    private InsightBuildMap.Places map;private AddressSpace from,to;private long oldBase,newBase;
    private final Map<String,Object> steps=new LinkedHashMap<>(),carried=new LinkedHashMap<>();private long last=System.nanoTime();
    private final Map<String,Integer> lost=new TreeMap<>(),failed=new TreeMap<>();private final Map<String,String> example=new TreeMap<>();
    private final List<String> rows=new ArrayList<>();

    private InsightDerive(ProgramDB old,ProgramDB now,JsonObject request){o=old;n=now;this.request=request;}

    /** The source is read from its working copy; a worker may hold that project. */
    static Map<String,Object> run(Program target,JsonObject q)throws Exception {
        boolean only=q.get("mapOnly").getAsBoolean();
        if(!only&&target.getListing().getNumInstructions()>0)throw new InsightWcOps.Refusal("invalid","The target has code already ("+target.getListing().getNumInstructions()+
            " instructions). Derive needs a new build imported without analysis: ghidra open FILE without --analysis; for a copy that was derived or edited before, ghidra changes discard first");
        var data=new DefaultProjectData(new ProjectLocator(Path.of(InsightWcOps.text(q,"sourceRoot")).toAbsolutePath().toString(),InsightWcOps.PROJECT),false,false);
        Object consumer=new Object();DomainObject source=null;
        try{
            DomainFile file=data.getFile(InsightWcOps.text(q,"sourceProgram"));if(file==null)throw new InsightWcOps.Refusal("not_found","The source working copy holds no program");
            source=file.getImmutableDomainObject(consumer,DomainFile.DEFAULT_VERSION,InsightWcOps.MONITOR);
            return new InsightDerive((ProgramDB)source,(ProgramDB)target,q).derive(only);
        }finally{if(source!=null)source.release(consumer);data.close();}
    }
    private void step(String name){
        double seconds=(System.nanoTime()-last)/1e8/10;last=System.nanoTime();steps.put(name,Math.round(seconds*10)/10.0);
        InsightWcOps.phase("derived",Map.of("step",name,"seconds",steps.get(name)));
    }
    private void start(String what)throws Exception {start(what,0);}
    private void start(String what,long total)throws Exception {monitor.checkCancelled();InsightWcOps.phase("deriving",Map.of("step",what));monitor.setMessage(what);monitor.initialize(total);}

    private Map<String,Object> derive(boolean only)throws Exception {
        if(!o.getLanguageID().equals(n.getLanguageID()))throw new InsightWcOps.Refusal("invalid","Source and target have different languages");
        from=o.getAddressFactory().getDefaultAddressSpace();to=n.getAddressFactory().getDefaultAddressSpace();oldBase=o.getImageBase().getOffset();newBase=n.getImageBase().getOffset();
        start("map");
        map=new InsightBuildMap(InsightBuildMap.Image.of(o),InsightBuildMap.Image.of(n),n.getLanguage(),monitor).places();
        if(request.has("mapOut"))map.write(Path.of(InsightWcOps.text(request,"mapOut")),v->{Function f=o.getFunctionManager().getFunctionAt(from.getAddress(oldBase+v));return f==null?null:f.getName(true);});
        step("map");
        var result=new LinkedHashMap<String,Object>();result.put("functions",functionCounts());
        if(!only){
            n.setEventsEnabled(false);int tx=n.startTransaction("Insight derive");boolean done=false;
            try{
                types();instructions();data();functions();fresh();changed();signatures();labels();notes();references();bodies();
                n.setEventsEnabled(true);analyze();done=true;
            }finally{n.setEventsEnabled(true);n.endTransaction(tx,done);}
            start("save");InsightWcOps.save(n,"Insight derive");step("save");
            result.put("carried",carried);
        }else unplaced();
        if(!lost.isEmpty())result.put("notCarried",lost);
        if(!failed.isEmpty()){result.put("failed",failed);result.put("failedExample",example);}
        try(var w=Files.newBufferedWriter(Path.of(InsightWcOps.text(request,"report")))){
            w.write("#kind\told_address\tnew_address\tlikeness\twhat\n");Collections.sort(rows);for(String row:rows)w.write(row+"\n");
        }
        result.put("seconds",steps);return result;
    }
    /** How the functions of the old program fared, those with a name of a person, an import or a library apart. */
    private Map<String,Object> functionCounts(){
        var all=new TreeMap<String,Integer>();var named=new TreeMap<String,Integer>();
        for(Function f:o.getFunctionManager().getFunctions(true)){
            int v=rva(f.getEntryPoint()),p=v<0?-1:map.piece(v),w=v<0?-1:map.place(v);
            String state=w<0?"missing":map.state[p]!=InsightBuildMap.CERTAIN?"tentative":map.copied(p)?"certain":"certainChangedCode";
            all.merge(state,1,Integer::sum);if(f.getSymbol().getSource()!=SourceType.DEFAULT)named.merge(state,1,Integer::sum);
        }
        return Map.of("all",all,"named",named);
    }

    // ---------------------------------------------------------------- addresses

    private int rva(Address a){if(a==null||a.getAddressSpace()!=from)return -1;long v=a.getOffset()-oldBase;return v<0||v>=map.old.size?-1:(int)v;}
    private Address at(int v){return to.getAddress(newBase+v);}
    /** The certain new place of an old address, or null. Header, unwind table and resources come with the import. */
    private Address sure(Address a){int v=rva(a);if(v<0||!map.certain(v))return null;int w=map.place(v);return w<0?null:at(w);}
    private boolean imported(Address a){int v=rva(a);if(v<0)return false;int s=map.old.section(v);return s<0||map.old.skip[s];}
    /** The new place of an old address in copied code or certain data. */
    private Address copied(Address a){int v=rva(a);if(v<0)return null;int p=map.piece(v);return p>=0&&!map.copied(p)?null:sure(a);}
    /** Copied parts of a body; false when a part was not copied. */
    private boolean body(AddressSetView body,AddressSet out){
        boolean whole=true;
        for(AddressRange r:body){
            int v=rva(r.getMinAddress()),end=rva(r.getMaxAddress());if(v<0||end<0){whole=false;continue;}
            while(v<=end){
                int p=map.piece(v);if(p<0){int next=Arrays.binarySearch(map.begin,v);next=-next-1;int to=next<map.begin.length?Math.min(map.begin[next],end+1):end+1;if(to-v>15)whole=false;v=to;continue;}
                int stop=Math.min(end+1,map.end[p]);if(map.copied(p))out.add(at(map.place(v)),at(map.place(v)+stop-v-1));else whole=false;v=stop;
            }
        }
        return whole;
    }
    private void lose(String kind){lost.merge(kind,1,Integer::sum);}
    /** Something a person or an import wrote that did not arrive: counted, and a row of the report. */
    private void report(String kind,Address a,String what){
        lose(kind);int v=rva(a),p=v<0?-1:map.piece(v),w=v<0?-1:map.place(v);
        rows.add(kind+"\t"+a+"\t"+(w<0?"-":at(w))+"\t"+(p<0||map.to[p]<0?"-":"%.2f".formatted(map.like[p]))+"\t"+what.replaceAll("[\\t\\r\\n]+"," "));
    }
    private void fail(String kind,Object at,Throwable e){
        String key=kind+": "+e.getClass().getSimpleName();failed.merge(key,1,Integer::sum);example.putIfAbsent(key,at+" "+e.getMessage());
    }
    private static boolean written(SourceType s){return s==SourceType.USER_DEFINED||s==SourceType.IMPORTED;}

    // ---------------------------------------------------------------- types, code, data

    private DataTypeManager types;private final HashMap<Long,DataType> resolved=new HashMap<>();
    private DataType type(DataType d){
        if(d==null||d==DataType.DEFAULT)return d;long id=o.getDataTypeManager().getID(d);DataType r=resolved.get(id);
        if(r==null)resolved.put(id,r=types.resolve(d,DataTypeConflictHandler.REPLACE_HANDLER));return r;
    }
    private void types()throws Exception {
        start("types");types=n.getDataTypeManager();var all=new ArrayList<DataType>();o.getDataTypeManager().getAllDataTypes(all);
        types.addDataTypes(all,DataTypeConflictHandler.REPLACE_HANDLER,monitor);for(DataType d:all)type(d);carried.put("types",all.size());step("types");
    }
    /** Adds a row of commands without a gap; much faster than one by one, because Ghidra looks for conflicts once. */
    private int add(InstructionBlock block)throws CodeUnitInsertionException {
        if(block==null||block.isEmpty())return 0;
        var set=new InstructionSet(n.getAddressFactory());block.setStartOfFlow(true);set.addBlock(block);n.getListing().addInstructions(set,false);
        if(block.hasInstructionError())fail("instructions",block.getStartAddress(),new IllegalStateException(block.getInstructionConflict().getConflictMessage()));
        return block.getInstructionsAddedCount();
    }
    private void instructions()throws Exception {
        start("instructions");ProgramContext context=n.getProgramContext();var flow=new DisassemblerContextImpl(context);
        byte[] a=map.old.b,b=map.now.b;int count=0;
        // In the order of the new file, which the database takes fastest.
        long[] order=new long[map.begin.length];int k=0;for(int i=0;i<order.length;i++)if(map.copied(i))order[k++]=(long)map.to[i]<<32|i;Arrays.sort(order,0,k);monitor.initialize(k);
        for(int z=0;z<k;z++){
            if((z&1023)==0){monitor.checkCancelled();monitor.setProgress(z);}
            int p=(int)order[z],move=map.to[p]-map.begin[p];InstructionBlock block=null;
            for(Instruction i:o.getListing().getInstructions(new AddressSet(from.getAddress(oldBase+map.begin[p]),from.getAddress(oldBase+map.end[p]-1)),true)){
                int v=rva(i.getMinAddress()),w=v+move;Address x=at(w);
                try{
                    InstructionPrototype prototype=i.getPrototype();int length=prototype.getLength();var buffer=new ByteMemBufferImpl(x,Arrays.copyOfRange(b,w,Math.min(w+16,b.length)),false);
                    // Other bytes can be another form of the command, which only the disassembler knows.
                    if(!Arrays.equals(a,v,v+length,b,w,w+length)){flow.flowStart(x);try{prototype=n.getLanguage().parse(buffer,flow,false);}finally{flow.flowEnd(x);}}
                    if(i.isLengthOverridden()){
                        count+=add(block);block=null;
                        Instruction made=n.getListing().createInstruction(x,prototype,buffer,new ProgramProcessorContext(context,x),prototype.getLength()>i.getLength()?i.getLength():0);count++;
                        if(i.isFallThroughOverridden())made.setFallThrough(sure(i.getFallThrough()));made.setFlowOverride(i.getFlowOverride());continue;
                    }
                    var made=new PseudoInstruction(n,x,prototype,buffer,new ProgramProcessorContext(context,x));
                    if(i.isFallThroughOverridden())made.setFallThrough(sure(i.getFallThrough()));
                    if(i.getFlowOverride()!=FlowOverride.NONE)made.setFlowOverride(i.getFlowOverride());
                    if(block!=null&&!block.getMaxAddress().isSuccessor(x)){count+=add(block);block=null;}
                    if(block==null)block=new InstructionBlock(x);block.addInstruction(made);
                }catch(UnknownInstructionException|InsufficientBytesException|CodeUnitInsertionException|AddressOverflowException e){fail("instruction",i.getMinAddress(),e);}
            }
            count+=add(block);
        }
        carried.put("instructions",count);step("instructions");
    }
    private void data()throws Exception {
        start("data",o.getListing().getNumDefinedData());Listing l=n.getListing();int count=0,seen=0;
        for(Data d:o.getListing().getDefinedData(true)){
            if((++seen&4095)==0){monitor.checkCancelled();monitor.setProgress(seen);}
            Address f=d.getMinAddress();if(imported(f)||rva(f)<0)continue;Address x=copied(f);if(x==null){lose("data items");continue;}
            try{
                DataType t=type(d.getDataType());int length=t.getLength()>0?t.getLength():d.getLength();Data have=l.getDefinedDataAt(x);
                if(have==null||have.getDataType()!=t||t.getLength()<=0&&have.getLength()!=length){
                    try{have=l.createData(x,t,length);}
                    catch(CodeUnitInsertionException taken){
                        Address end=x.add(length-1);if(l.getInstructionContaining(x)!=null||l.getInstructions(new AddressSet(x,end),true).hasNext()){lose("data items over code");continue;}
                        l.clearCodeUnits(x,end,false);have=l.createData(x,t,length);
                    }
                }
                for(String s:d.getNames())have.setValue(s,d.getValue(s));count++;
            }catch(Exception e){fail("data",f,e);}
        }
        carried.put("data",count);step("data");
    }

    // ---------------------------------------------------------------- functions

    /** New functions whose body has to be found again, in order. */
    private final Set<Address> renew=new LinkedHashSet<>();
    private final Map<Long,Namespace> spaces=new HashMap<>();
    private Namespace space(Namespace s)throws Exception {
        if(s==null||s.isGlobal())return n.getGlobalNamespace();Namespace r=spaces.get(s.getID());if(r!=null)return r;SymbolTable t=n.getSymbolTable();
        if(s instanceof Function f){Address x=sure(f.getEntryPoint());r=x==null?null:n.getFunctionManager().getFunctionAt(x);}
        else{
            Namespace up=space(s.getParentNamespace());if(up==null)return null;SourceType source=s.getSymbol().getSource();
            String name=s.getName();
            // Ghidra names the labels of a switch after its address.
            if(source==SourceType.ANALYSIS&&name.matches("switchD_[0-9a-f]+")){Address x=sure(from.getAddress(Long.parseUnsignedLong(name.substring(8),16)));if(x==null)return null;name="switchD_"+x;}
            r=t.getNamespace(name,up);
            if(r==null)r=s instanceof GhidraClass?t.createClass(up,name,source):s instanceof Library?t.createExternalLibrary(name,source):t.createNameSpace(up,name,source);
        }
        if(r!=null)spaces.put(s.getID(),r);return r;
    }
    private void name(Function old,Function now)throws Exception {
        Symbol s=old.getSymbol();if(s.getSource()==SourceType.DEFAULT)return;
        Namespace up=space(old.getParentNamespace());now.getSymbol().setNameAndNamespace(old.getName(),up==null?n.getGlobalNamespace():up,s.getSource());
    }
    /** Functions of copied code, with their bodies. */
    private void functions()throws Exception {
        start("functions",o.getFunctionManager().getFunctionCount());FunctionManager old=o.getFunctionManager(),now=n.getFunctionManager();int count=0;
        // The import makes a function of every entry of the unwind table, also of parts of functions.
        var bodies=new AddressSet();var entries=new HashSet<Address>();
        for(Function f:old.getFunctions(true)){Address x=copied(f.getEntryPoint());if(x!=null){entries.add(x);body(f.getBody(),bodies);}}
        var inside=new ArrayList<Address>();for(Function f:now.getFunctions(true))if(!entries.contains(f.getEntryPoint())&&bodies.contains(f.getEntryPoint()))inside.add(f.getEntryPoint());
        for(Address x:inside)now.removeFunction(x);
        for(Function f:old.getFunctions(true)){
            Address x=copied(f.getEntryPoint());if(x==null)continue;if((++count&1023)==0){monitor.checkCancelled();monitor.setProgress(count);}
            try{
                var b=new AddressSet();if(!body(f.getBody(),b))renew.add(x);b.add(x);
                for(var others=now.getFunctionsOverlapping(b);others.hasNext();){
                    Function g=others.next();if(g.getEntryPoint().equals(x))continue;
                    if(b.contains(g.getEntryPoint())){b.delete(g.getBody().intersect(b));b.add(x);renew.add(x);}
                    else{var left=new AddressSet(g.getBody().subtract(b));left.add(g.getEntryPoint());g.setBody(left);renew.add(g.getEntryPoint());}
                }
                Function w=now.getFunctionAt(x);
                if(w==null)w=now.createFunction(null,x,b,SourceType.DEFAULT);else if(!w.getBody().equals(b))w.setBody(b);
                name(f,w);
            }catch(Exception e){fail("function",f.getEntryPoint(),e);}
        }
        for(Function f:old.getExternalFunctions())try{external(f.getExternalLocation());}catch(Exception e){fail("external",f.getName(),e);}
        carried.put("functions",count);step("functions");
    }
    private ExternalLocation external(ExternalLocation e)throws Exception {
        ExternalManager x=n.getExternalManager();Namespace up=space(e.getParentNameSpace());String label=e.getLabel(),original=e.getOriginalImportedName();ExternalLocation r=null;
        if(original!=null){Namespace lib=e.getParentNameSpace();while(!(lib instanceof Library))lib=lib.getParentNamespace();r=x.getUniqueExternalLocation(space(lib),original);if(r!=null&&!label.equals(r.getLabel()))r.setName(up,label,e.getSource());}
        if(r==null)r=x.getUniqueExternalLocation(up,label);
        if(r!=null){if(e.isFunction()&&!r.isFunction())r.createFunction();return r;}
        return e.isFunction()?x.addExtFunction(up,label,e.getAddress(),e.getSource()):x.addExtLocation(up,label,e.getAddress(),e.getSource());
    }
    /** The changed and new code. */
    private final AddressSet analyzed=new AddressSet();
    /** Changed and new code: disassembled, with a function where the unwind table or the old program has one. */
    private void fresh()throws Exception {
        start("changed code");Listing l=n.getListing(),old=o.getListing();FunctionManager now=n.getFunctionManager();var heads=new ArrayList<Address>();var code=new AddressSet();
        for(MemoryBlock b:n.getMemory().getBlocks())if(b.isExecute()&&b.isInitialized())code.add(b.getAddressRange());
        Set<Integer> continued=map.now.continued();
        for(int[] f:map.fresh){
            Address x=at(f[0]),was=f[3]<0?null:from.getAddress(oldBase+f[3]);
            boolean known=was!=null&&old.getInstructionAt(was)!=null;if(!known&&f[2]==0)continue;
            // A part of a function has its own unwind entry, and the import made a function of it.
            boolean function=!known?!continued.contains(f[0]):o.getFunctionManager().getFunctionAt(was)!=null;
            if(!function&&f[2]==1)now.removeFunction(x);
            if(l.getInstructionAt(x)==null&&!new DisassembleCommand(x,code,true).applyTo(n,monitor)){lose("new code Ghidra does not disassemble");continue;}
            analyzed.add(x,at(f[1]-1));if(function)heads.add(x);
            monitor.checkCancelled();
        }
        for(Address x:heads){
            if(now.getFunctionAt(x)==null&&now.getFunctionContaining(x)==null)new CreateFunctionCmd(x).applyTo(n,monitor);
            Function f=now.getFunctionContaining(x);if(f!=null)renew.add(f.getEntryPoint());
        }
        carried.put("analyzedCodePieces",map.fresh.size());step("changed code");
    }
    /** Names of functions whose code changed, thunks of all, and the report of functions without a certain place. */
    private void changed()throws Exception {
        start("names");FunctionManager now=n.getFunctionManager();int changed=0;var thunks=new ArrayList<Function>();
        for(Function f:o.getFunctionManager().getFunctions(true)){
            int v=rva(f.getEntryPoint());Address x=sure(f.getEntryPoint());Function w=x==null?null:now.getFunctionAt(x);boolean named=f.getSymbol().getSource()!=SourceType.DEFAULT;
            if(w==null){
                if(!named){lose("functions without a name");continue;}
                int p=v<0?-1:map.piece(v);boolean tentative=v>=0&&map.place(v)>=0&&p>=0&&map.state[p]!=InsightBuildMap.CERTAIN;
                report(tentative?"function (tentative)":"function (missing)",f.getEntryPoint(),f.getName(true));continue;
            }
            if(f.isThunk())thunks.add(f);
            if(map.copied(map.piece(v)))continue;
            try{name(f,w);changed++;if(named)rows.add("function carried, code changed\t"+f.getEntryPoint()+"\t"+x+"\t"+"%.2f".formatted(map.like[map.piece(v)])+"\t"+f.getName(true));}
            catch(Exception e){fail("function",f.getEntryPoint(),e);}
        }
        for(Function f:thunks)try{
            Function to=f.getThunkedFunction(false);Address x=to.isExternal()?null:sure(to.getEntryPoint());
            Function target=to.isExternal()?external(to.getExternalLocation()).getFunction():x==null?null:now.getFunctionAt(x);
            if(target!=null)now.getFunctionAt(sure(f.getEntryPoint())).setThunkedFunction(target);
        }catch(Exception e){fail("thunk",f.getEntryPoint(),e);}
        carried.put("functionsWithChangedCode",changed);step("names");
    }
    private VariableStorage storage(Variable v)throws Exception {return v.getVariableStorage().clone(n);}
    private void signatures()throws Exception {
        start("signatures",o.getFunctionManager().getFunctionCount());FunctionManager old=o.getFunctionManager(),now=n.getFunctionManager();int count=0,locals=0,seen=0;var all=new ArrayList<Function>();
        old.getFunctions(true).forEach(all::add);old.getExternalFunctions().forEach(all::add);
        for(Function f:all){
            if((++seen&1023)==0){monitor.checkCancelled();monitor.setProgress(seen);}
            if(f.isThunk())continue;
            try{
                Function w;boolean same=true;
                if(f.isExternal())w=external(f.getExternalLocation()).getFunction();
                else{Address x=sure(f.getEntryPoint());w=x==null?null:now.getFunctionAt(x);same=map.copied(map.piece(Math.max(0,rva(f.getEntryPoint()))));}
                if(w==null||w.isThunk())continue;
                Parameter[] p=f.getParameters();boolean custom=f.hasCustomVariableStorage();
                // What analysis found out about changed code it finds out again.
                if((same||written(f.getSignatureSource()))&&(p.length>0||f.getSignatureSource()!=SourceType.DEFAULT||f.getReturnType()!=DataType.DEFAULT||custom||!f.getCallingConventionName().equals(w.getCallingConventionName()))){
                    var parameters=new ArrayList<Variable>();
                    for(Parameter q:p){if(q.isAutoParameter())continue;var made=custom?new ParameterImpl(q.getName(),type(q.getDataType()),storage(q),n,q.getSource()):new ParameterImpl(q.getName(),type(q.getDataType()),n,q.getSource());if(q.getComment()!=null)made.setComment(q.getComment());parameters.add(made);}
                    Parameter back=f.getReturn();var result=custom?new ReturnParameterImpl(type(back.getFormalDataType()),storage(back),n):new ReturnParameterImpl(type(back.getFormalDataType()),n);
                    w.updateFunction(f.getCallingConventionName(),result,parameters,custom?Function.FunctionUpdateType.CUSTOM_STORAGE:Function.FunctionUpdateType.DYNAMIC_STORAGE_FORMAL_PARAMS,true,f.getSignatureSource());count++;
                }
                if(f.hasVarArgs())w.setVarArgs(true);if(f.isInline())w.setInline(true);if(f.hasNoReturn())w.setNoReturn(true);
                if(f.getCallFixup()!=null)w.setCallFixup(f.getCallFixup());for(FunctionTag g:f.getTags())w.addTag(g.getName());
                Variable[] variables=f.getLocalVariables();
                if(!same){for(Variable v:variables)if(v.getSource()==SourceType.USER_DEFINED)report("local variable (code changed)",f.getEntryPoint(),f.getName()+" "+v.getDataType().getName()+" "+v.getName()+" "+v.getVariableStorage());continue;}
                if(f.getStackPurgeSize()!=w.getStackPurgeSize())w.setStackPurgeSize(f.getStackPurgeSize());
                StackFrame a=f.getStackFrame(),b=w.getStackFrame();if(a.getLocalSize()!=b.getLocalSize())b.setLocalSize(a.getLocalSize());if(a.getReturnAddressOffset()!=b.getReturnAddressOffset())b.setReturnAddressOffset(a.getReturnAddressOffset());
                for(Variable v:variables)try{
                    var made=new LocalVariableImpl(v.getName(),v.getFirstUseOffset(),type(v.getDataType()),storage(v),n);if(v.getComment()!=null)made.setComment(v.getComment());w.addLocalVariable(made,v.getSource());locals++;
                }catch(Exception e){fail("local variable",f.getEntryPoint()+" "+v.getName(),e);}
            }catch(Exception e){fail("signature",f.getEntryPoint(),e);}
        }
        carried.put("signatures",count);carried.put("localVariables",locals);step("signatures");
    }

    // ---------------------------------------------------------------- labels, notes, references

    private void labels()throws Exception {
        start("labels",o.getSymbolTable().getNumSymbols());SymbolTable old=o.getSymbolTable(),now=n.getSymbolTable();int count=0,seen=0;
        for(SymbolIterator it=old.getAllSymbols(false);it.hasNext();){
            Symbol s=it.next();if((++seen&4095)==0){monitor.checkCancelled();monitor.setProgress(seen);}
            if(s.getSymbolType()==SymbolType.NAMESPACE||s.getSymbolType()==SymbolType.CLASS){try{space((Namespace)s.getObject());}catch(Exception e){fail("namespace",s.getName(),e);}continue;}
            if(s.getSymbolType()!=SymbolType.LABEL||s.isExternal()||imported(s.getAddress()))continue;
            // Labels analysis put into changed code belong to the old commands.
            Address x=written(s.getSource())?sure(s.getAddress()):copied(s.getAddress());
            if(x==null){if(s.getSource()==SourceType.USER_DEFINED)report("label",s.getAddress(),s.getName(true));else lose("labels of analysis or import");continue;}
            try{
                Namespace up=space(s.getParentNamespace());if(up==null){if(!written(s.getSource())){lose("labels of analysis or import");continue;}up=n.getGlobalNamespace();}
                Symbol w=now.createLabel(x,s.getName(),up,s.getSource());if(s.isPrimary()&&!w.isPrimary())w.setPrimary();if(s.isPinned())w.setPinned(true);count++;
            }catch(Exception e){fail("label",s.getAddress(),e);}
        }
        for(var e=old.getExternalEntryPointIterator();e.hasNext();){Address x=sure(e.next());if(x!=null)now.addExternalEntryPoint(x);}
        carried.put("labels",count);step("labels");
    }
    private void notes()throws Exception {
        start("comments");Listing old=o.getListing(),now=n.getListing();int comments=0,marks=0;
        for(var it=old.getCommentAddressIterator(o.getMemory(),true);it.hasNext();){
            Address f=it.next();if(imported(f))continue;Address x=sure(f);
            for(CommentType k:CommentType.values()){String s=old.getComment(k,f);if(s==null)continue;if(x==null)report("comment",f,k+" "+s);else{now.setComment(x,k,s);comments++;}}
        }
        BookmarkManager bookmarks=n.getBookmarkManager();
        for(var it=o.getBookmarkManager().getBookmarksIterator();it.hasNext();){
            Bookmark m=it.next();if(imported(m.getAddress()))continue;boolean own=m.getTypeString().equals(BookmarkType.NOTE);Address x=own?sure(m.getAddress()):copied(m.getAddress());
            if(x!=null){bookmarks.setBookmark(x,m.getTypeString(),m.getCategory(),m.getComment());marks++;}else if(own)report("bookmark",m.getAddress(),m.getCategory()+" "+m.getComment());else lose("bookmarks of analysis");
        }
        EquateTable equates=n.getEquateTable();
        for(var it=o.getEquateTable().getEquates();it.hasNext();){
            Equate q=it.next();
            try{
                Equate w=equates.getEquate(q.getName());if(w==null)w=equates.createEquate(q.getName(),q.getValue());
                for(EquateReference r:q.getReferences()){Address x=copied(r.getAddress());if(x==null)report("equate",r.getAddress(),q.getName());else if(r.getDynamicHashValue()!=0)w.addReference(r.getDynamicHashValue(),x);else w.addReference(x,r.getOpIndex());}
            }catch(Exception e){fail("equate",q.getName(),e);}
        }
        ProgramContext a=o.getProgramContext(),b=n.getProgramContext();
        for(Register r:a.getRegistersWithValues()){
            if(!r.isBaseRegister())continue;
            for(var it=a.getRegisterValueAddressRanges(r);it.hasNext();){
                AddressRange g=it.next();RegisterValue v=a.getNonDefaultValue(r,g.getMinAddress());if(v==null||!v.hasAnyValue()||rva(g.getMinAddress())<0)continue;
                var places=new AddressSet();body(new AddressSet(g),places);for(AddressRange p:places)try{b.setRegisterValue(p.getMinAddress(),p.getMaxAddress(),v);}catch(Exception e){fail("register value",g,e);}
            }
        }
        var properties=o.getUsrPropertyManager().propertyManagers();while(properties.hasNext()){String s=properties.next();if(!s.equals("CallFixup"))lost.put("property map "+s,o.getUsrPropertyManager().getPropertyMap(s).getSize());}
        carried.put("comments",comments);carried.put("bookmarks",marks);step("comments");
    }
    /** Where the reference of a copied command goes now: read from its new bytes when the old bytes say the old target. */
    private Address target(int f,int x,Address q){
        int v=rva(q);if(v<0)return q.getAddressSpace()==from?to.getAddress(q.getOffset()):q;
        var a=map.old;var b=map.now;int w=-1;
        if(a.pointer(f)==v)w=b.pointer(x);
        else if(map.piece(f)>=0){
            Instruction i=n.getListing().getInstructionAt(at(x));int length=i==null?0:i.getLength();
            for(int k=1;k+4<=length&&w<0;k++){int d=a.i4(f+k);if(d+f+length==v)w=b.i4(x+k)+x+length;else if(d==v)w=b.i4(x+k);else if(k+8<=length&&a.i8(f+k)==oldBase+v)w=(int)(b.i8(x+k)-newBase);}
        }else if(a.i4(f)==v)w=b.i4(x);
        if(w<=0||w>=b.size)w=map.place(v);
        return w<0?null:at(w);
    }
    private void references()throws Exception {
        start("references",o.getReferenceManager().getReferenceSourceCount());ReferenceManager old=o.getReferenceManager(),now=n.getReferenceManager();int count=0,seen=0;
        for(var it=old.getReferenceSourceIterator(o.getMinAddress(),true);it.hasNext();){
            Address f=it.next();if((++seen&4095)==0){monitor.checkCancelled();monitor.setProgress(seen);}
            if(rva(f)<0||imported(f))continue;Address x=copied(f);
            Reference[] all=old.getReferencesFrom(f);boolean again=false;
            // A switch into code that changed is solved again, which Ghidra does for a jump without targets.
            if(x!=null)for(Reference r:all)if(r.getReferenceType().isJump()&&r.getReferenceType().isComputed()&&map.piece(rva(r.getToAddress()))>=0&&copied(r.getToAddress())==null)again=true;
            if(again){Function w=n.getFunctionManager().getFunctionContaining(x);if(w!=null)renew.add(w.getEntryPoint());}
            for(Reference r:all){
                SourceType s=r.getSource();
                if(again&&r.getReferenceType().isJump()&&r.getReferenceType().isComputed())continue;
                // Creating the command made these.
                if(s==SourceType.DEFAULT)continue;
                if(x==null){if(s==SourceType.USER_DEFINED)report("reference",f,"to "+r.getToAddress()+" "+r.getReferenceType());else lose("references of analysis");continue;}
                try{
                    int op=r.getOperandIndex();RefType k=r.getReferenceType();Address q=r.getToAddress();Reference w;
                    if(r instanceof ExternalReference e)w=now.addExternalReference(x,op,external(e.getExternalLocation()),s,k);
                    else if(q.isStackAddress())w=now.addStackReference(x,op,(int)q.getOffset(),k,s);
                    else if(q.isRegisterAddress())w=now.addRegisterReference(x,op,o.getRegister(q,0),k,s);
                    else{
                        Address y=target(rva(f),(int)(x.getOffset()-newBase),q);if(y==null){lose("references to a place without a partner");continue;}
                        w=r instanceof OffsetReference z?now.addOffsetMemReference(x,y,false,z.getOffset(),k,s,op):r instanceof ShiftedReference z?now.addShiftedMemReference(x,y,z.getShift(),k,s,op):now.addMemoryReference(x,y,k,s,op);
                    }
                    if(r.isPrimary()!=w.isPrimary())now.setPrimary(w,r.isPrimary());count++;
                }catch(Exception e){fail("reference",f,e);}
            }
        }
        carried.put("references",count);step("references");
    }
    /** Once the references are there, which lead through the switches. */
    private void bodies()throws Exception {
        start("bodies");FunctionManager now=n.getFunctionManager();
        for(Address x:renew){monitor.checkCancelled();Function f=now.getFunctionAt(x);if(f!=null)try{CreateFunctionCmd.fixupFunctionBody(n,f,monitor);}catch(Exception e){fail("body",x,e);}}
        carried.put("bodiesFoundAgain",renew.size());step("bodies");
    }
    /** With --map-only: the functions with a name that would not be carried over. */
    private void unplaced(){
        for(Function f:o.getFunctionManager().getFunctions(true)){
            if(f.getSymbol().getSource()==SourceType.DEFAULT||sure(f.getEntryPoint())!=null)continue;
            int v=rva(f.getEntryPoint());report(v>=0&&map.place(v)>=0?"function (tentative)":"function (missing)",f.getEntryPoint(),f.getName(true));
        }
    }

    // ---------------------------------------------------------------- analysis

    /** Analyzers that look at the whole program whatever is selected; their results were copied. */
    private static final String[] WHOLE={"Windows x86 PE RTTI Analyzer","WindowsResourceReference","Function ID","Non-Returning Functions - Discovered"};
    private void analyze()throws Exception {
        start("analysis");var set=new AddressSet(analyzed);FunctionManager now=n.getFunctionManager();for(Address x:renew){Function f=now.getFunctionAt(x);if(f!=null)set.add(f.getBody());}
        n.flushEvents();ghidra.app.script.GhidraScriptUtil.acquireBundleHostReference();
        try{
            var manager=AutoAnalysisManager.getAnalysisManager(n);var options=n.getOptions(Program.ANALYSIS_PROPERTIES);manager.initializeOptions();
            var on=new ArrayList<String>();for(String name:WHOLE)if(options.contains(name)&&options.getBoolean(name,true)){on.add(name);options.setBoolean(name,false);}
            manager.initializeOptions();
            // An empty set would mean the whole program.
            if(!set.isEmpty()){manager.reAnalyzeAll(set);manager.startAnalysis(monitor);}
            for(String name:on)options.setBoolean(name,true);
            monitor.checkCancelled();
            if(manager.getMessageLog().toString().contains("OutOfMemory"))throw new IllegalStateException("The analysis of the changed code ran out of memory; raise the worker heap (profile setting workerHeap)");
            GhidraProgramUtilities.markProgramAnalyzed(n);
        }finally{ghidra.app.script.GhidraScriptUtil.releaseBundleHostReference();}
        carried.put("analyzedBytes",set.getNumAddresses());step("analysis");
    }
}

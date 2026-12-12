import com.google.gson.*;
import ghidra.GhidraApplicationLayout;
import ghidra.framework.*;
import ghidra.framework.model.*;
import ghidra.base.project.GhidraProject;
import ghidra.program.model.listing.*;
import ghidra.program.model.address.*;
import ghidra.feature.vt.api.db.VTSessionDB;
import ghidra.feature.vt.api.main.*;
import ghidra.feature.vt.api.util.VTOptions;
import ghidra.feature.vt.gui.actions.AutoVersionTrackingTask;
import ghidra.feature.vt.gui.util.VTOptionDefines;
import ghidra.framework.options.OptionType;
import ghidra.framework.options.ToolOptions;
import ghidra.util.classfinder.ClassSearcher;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.*;
import java.util.*;
import java.nio.file.*;

/**
 * Persistent native VT session with owned source/destination programs, never caller GPR paths. A thin layer over
 * Ghidra's Version Tracking API (#220): correlators by the names Ghidra's registry gives them, options by Ghidra's own
 * option names, Ghidra's defaults for whatever the caller leaves out.
 */
class InsightVersionTracking {
    /**
     * Ghidra's monitor for long correlation (#220): cancelled when the owner cancels the request (its client is gone),
     * and Ghidra's own progress messages reported as `progress` phases at most every few seconds.
     */
    static final class Progress extends TaskMonitorAdapter {
        static final long EVERY_NS=5_000_000_000L;
        String message="";long maximum,value,reported=System.nanoTime();
        Progress(){super(true);}
        // Ghidra 12 checks both: isCancelled() in loops, checkCancelled() (its own field, not isCancelled()) elsewhere.
        @Override public boolean isCancelled(){return InsightWcOps.cancelled()||super.isCancelled();}
        @Override public void checkCanceled()throws CancelledException{if(isCancelled())throw new CancelledException();}
        @Override public void checkCancelled()throws CancelledException{if(isCancelled())throw new CancelledException();}
        @Override public void setMessage(String text){message=text==null?"":text;report();}
        @Override public void initialize(long max){maximum=max;value=0;}
        @Override public void setMaximum(long max){maximum=max;}
        @Override public long getMaximum(){return maximum;}
        @Override public void setProgress(long next){value=next;report();}
        @Override public void incrementProgress(long amount){value+=amount;report();}
        @Override public long getProgress(){return value;}
        void report(){
            long now=System.nanoTime();if(now-reported<EVERY_NS)return;reported=now;
            InsightWcOps.phase("progress",Map.of("message",message,"done",value,"total",maximum));
        }
    }
    /** Ghidra's program correlators by name, in Ghidra's priority order (as AbstractGhidraVersionTrackingScript finds them). */
    static Map<String,VTProgramCorrelatorFactory> factories(){
        List<VTProgramCorrelatorFactory> all=new ArrayList<>(ClassSearcher.getInstances(VTProgramCorrelatorFactory.class));
        all.sort(Comparator.comparingInt(VTProgramCorrelatorFactory::getPriority));
        Map<String,VTProgramCorrelatorFactory> out=new LinkedHashMap<>();for(var factory:all)out.put(factory.getName(),factory);
        return out;
    }
    /**
     * The option names `apply` passes to Ghidra (VTOptionDefines): Auto Version Tracking's, and the accept and apply-markup
     * options it hands to the markup it applies. Ghidra reads each with its own default.
     */
    static List<String> autoOptionNames()throws Exception{
        List<String> groups=List.of(VTOptionDefines.AUTO_VT_OPTIONS_NAME,VTOptionDefines.ACCEPT_MATCH_OPTIONS_NAME,VTOptionDefines.APPLY_MARKUP_OPTIONS_NAME);
        Set<String> out=new TreeSet<>();
        for(var field:VTOptionDefines.class.getFields())
            if(field.getType()==String.class&&java.lang.reflect.Modifier.isStatic(field.getModifiers())){
                String name=(String)field.get(null);
                for(String group:groups)if(name.startsWith(group+"."))out.add(name);
            }
        return new ArrayList<>(out);
    }
    /** An option value as JSON shows it, with its type (and an enum's choices). */
    static Map<String,Object> described(Object value,OptionType type){
        Map<String,Object> row=new LinkedHashMap<>();row.put("type",type.name().replace("_TYPE","").toLowerCase());
        if(value instanceof Enum<?> choice){row.put("default",choice.name());row.put("choices",Arrays.stream(choice.getDeclaringClass().getEnumConstants()).map(Enum::name).toList());}
        else row.put("default",value instanceof Boolean||value instanceof Number||value instanceof String?value:Objects.toString(value,null));
        return row;
    }
    /** What `create --correlators` and `apply --options` take: Ghidra's names, descriptions and default values. */
    static Object catalog()throws Exception{
        List<Object> correlators=new ArrayList<>();
        for(var factory:factories().values()){
            Map<String,Object> defaults=new LinkedHashMap<>();var options=factory.createDefaultOptions();
            for(String name:options.getOptionNames())defaults.put(name,described(options.getObject(name,null),options.getType(name)));
            Map<String,Object> row=new LinkedHashMap<>();
            row.put("name",factory.getName());row.put("description",factory.getDescription());row.put("options",defaults);correlators.add(row);
        }
        return Map.of("correlators",correlators,"auto_version_tracking_options",autoOptionNames());
    }
    /** One caller value as the type Ghidra asks for; an enum by the name of one of its constants. */
    @SuppressWarnings({"unchecked","rawtypes"})
    static Object value(String name,JsonElement raw,OptionType type,Object fallback){
        if(raw==null||!raw.isJsonPrimitive())throw new IllegalArgumentException("Option "+name+" needs a boolean, number or string");
        var p=raw.getAsJsonPrimitive();
        try{
            return switch(type){
                case BOOLEAN_TYPE->{if(!p.isBoolean())throw new IllegalArgumentException();yield p.getAsBoolean();}
                case INT_TYPE->p.getAsBigDecimal().intValueExact();
                case LONG_TYPE->p.getAsBigDecimal().longValueExact();
                case DOUBLE_TYPE->p.getAsDouble();
                case FLOAT_TYPE->p.getAsFloat();
                case STRING_TYPE->p.getAsString();
                case ENUM_TYPE->{
                    if(!(fallback instanceof Enum<?> choice))throw new IllegalArgumentException("Option "+name+" has no enum default to resolve "+p.getAsString());
                    try{yield Enum.valueOf((Class)choice.getDeclaringClass(),p.getAsString());}
                    catch(IllegalArgumentException unknown){throw new IllegalArgumentException("Option "+name+" takes one of "+Arrays.toString(choice.getDeclaringClass().getEnumConstants()));}
                }
                default->throw new IllegalArgumentException("Option "+name+" has type "+type+", which this command cannot set");
            };
        }catch(IllegalArgumentException|ArithmeticException|UnsupportedOperationException wrong){
            if(wrong.getMessage()!=null&&wrong.getMessage().startsWith("Option "))throw (IllegalArgumentException)wrong;
            throw new IllegalArgumentException("Option "+name+" needs a "+type.name().replace("_TYPE","").toLowerCase()+" value");
        }
    }
    /** A correlator's default options with the caller's values set (names as Ghidra lists them). */
    static VTOptions options(VTProgramCorrelatorFactory factory,JsonObject given){
        VTOptions options=factory.createDefaultOptions();if(given==null)return options;
        for(var entry:given.entrySet()){
            String name=entry.getKey();
            if(!options.contains(name))throw new IllegalArgumentException("Correlator "+factory.getName()+" has no option "+name+"; it has "+options.getOptionNames());
            options.putObject(name,value(name,entry.getValue(),options.getType(name),options.getObject(name,null)));
        }
        return options;
    }
    /**
     * Auto Version Tracking's options: the caller's values, read as the type AutoVersionTrackingTask asks for; every read
     * is recorded with the value used, Ghidra's default included.
     */
    static final class AutoOptions extends ToolOptions {
        final JsonObject given;final Map<String,Object> used=new TreeMap<>();
        AutoOptions(JsonObject given){super("Version Tracking");this.given=given;}
        Object read(String name,Object fallback,OptionType type){
            Object chosen=given.has(name)?value(name,given.get(name),type,fallback):fallback;
            used.put(name,chosen instanceof Enum<?> choice?choice.name():chosen);return chosen;
        }
        @Override public boolean getBoolean(String name,boolean fallback){return (Boolean)read(name,fallback,OptionType.BOOLEAN_TYPE);}
        @Override public int getInt(String name,int fallback){return (Integer)read(name,fallback,OptionType.INT_TYPE);}
        @Override public double getDouble(String name,double fallback){return (Double)read(name,fallback,OptionType.DOUBLE_TYPE);}
        @SuppressWarnings("unchecked")
        @Override public <T extends Enum<T>> T getEnum(String name,T fallback){return (T)read(name,fallback,OptionType.ENUM_TYPE);}
    }
    static JsonObject object(JsonObject p,String key){return p.has(key)&&p.get(key).isJsonObject()?p.getAsJsonObject(key):new JsonObject();}
    /**
     * Ghidra's Auto Version Tracking from a source program GZF into the open `destination` program (#195): its correlators,
     * accepted matches and applied markup (names, signatures, comments, data), with Ghidra's defaults for every option
     * the caller did not set (#220). The source is imported into a temporary project under `root`. As Ghidra's
     * AutoVersionTrackingScript does, the destination is saved (after Ghidra's analysis of the applied markup) while the
     * session still holds it, and only then is the session released.
     */
    static Map<String,Object> apply(Program destination,String sourceSnapshot,String root,JsonObject p)throws Exception{
        JsonObject given=object(p,"options");
        List<String> known=autoOptionNames();
        // ToolOptions would ignore a misspelt name; a value that is not a JSON scalar can never be read as one.
        for(var entry:given.entrySet()){
            if(!known.contains(entry.getKey()))throw new IllegalArgumentException("Unknown Auto Version Tracking option "+entry.getKey()+"; version-tracking options lists them");
            if(!entry.getValue().isJsonPrimitive())throw new IllegalArgumentException("Option "+entry.getKey()+" needs a boolean, number or string");
        }
        Object consumer=new Object();GhidraProject project=null;Program source=null;VTSessionDB session=null;Progress monitor=new Progress();
        try{
            project=GhidraProject.createProject(root,"source",true);
            DomainFile file=project.getProjectData().getRootFolder().createFile("Source",Path.of(sourceSnapshot).toFile(),TaskMonitor.DUMMY);
            source=(Program)file.getDomainObject(consumer,true,false,TaskMonitor.DUMMY);
            session=new VTSessionDB("Auto Version Tracking",source,destination,consumer);
            var options=new AutoOptions(given);
            new AutoVersionTrackingTask(session,options).run(monitor);
            InsightWcOps.save(destination,"Auto Version Tracking");
            List<Object> sets=new ArrayList<>(),markupErrors=new ArrayList<>();int accepted=0,applied=0;
            for(var set:session.getMatchSets())sets.add(Map.of("correlator",set.getProgramCorrelatorInfo().getName(),"matches",set.getMatchCount()));
            // One association per source/destination pair, however many correlators found it.
            for(var association:session.getAssociationManager().getAssociations()){
                if(association.getStatus()!=VTAssociationStatus.ACCEPTED)continue;
                accepted++;var markup=association.getMarkupStatus();if(markup.hasAppliedMarkup())applied++;
                if(markup.hasErrors())markupErrors.add(Map.of("source",association.getSourceAddress().toString(),"destination",association.getDestinationAddress().toString()));
            }
            Map<String,Object> result=new LinkedHashMap<>();
            result.put("source",source.getName());result.put("sourceFunctions",source.getFunctionManager().getFunctionCount());
            result.put("destinationFunctions",destination.getFunctionManager().getFunctionCount());
            result.put("accepted",accepted);result.put("withAppliedMarkup",applied);result.put("markupErrors",markupErrors);result.put("matchSets",sets);
            result.put("options",options.used);
            // Cancelled, Ghidra keeps what it applied so far (AutoVersionTrackingTask commits on cancel).
            if(monitor.isCancelled())result.put("cancelled",true);
            return result;
        }finally{if(session!=null)session.release(consumer);if(source!=null)source.release(consumer);if(project!=null)project.close();}
    }
    static String text(JsonObject p,String key){return p.has(key)?p.get(key).getAsString():"";}
    static Map<String,Object> match(VTMatch value){var association=value.getAssociation();return Map.of("set_id",value.getMatchSet().getID(),
        "source",value.getSourceAddress().toString(),"destination",value.getDestinationAddress().toString(),
        "similarity",value.getSimilarityScore().getScore(),"confidence",value.getConfidenceScore().getScore(),
        "status",association.getStatus().toString(),"type",association.getType().toString(),"markup_status",association.getMarkupStatus().toString());}
    /** One page of matches and of each unmatched list: `offset` and `limit` apply to each of them. */
    static Object matches(VTSessionDB session,JsonObject p){
        long limit=p.has("limit")?p.get("limit").getAsLong():100,offset=p.has("offset")?p.get("offset").getAsLong():0,total=0;List<Object> rows=new ArrayList<>(),sets=new ArrayList<>();Set<Address> sourceMatches=new HashSet<>(),destinationMatches=new HashSet<>();
        for(var set:session.getMatchSets()){
            sets.add(Map.of("id",set.getID(),"correlator",set.getProgramCorrelatorInfo().getName(),"count",set.getMatchCount()));
            for(var value:set.getMatches()){sourceMatches.add(value.getSourceAddress());destinationMatches.add(value.getDestinationAddress());if(total++<offset)continue;if(rows.size()<limit)rows.add(match(value));}}
        return Map.of("match_sets",sets,"items",rows,"total",total,"offset",offset,"limit",limit,"complete",offset+rows.size()>=total,
            "unmatched_source",unmatched(session.getSourceProgram(),sourceMatches,offset,limit),"unmatched_destination",unmatched(session.getDestinationProgram(),destinationMatches,offset,limit),
            "score_semantics","Native VT scores are correlator-specific, not calibrated probabilities. Unmatched means no association from these configured correlators, not proof of no equivalent function.");
    }
    /** A page of the functions of `program` no correlator associated. */
    static Object unmatched(Program program,Set<Address> matched,long offset,long limit){List<Object> rows=new ArrayList<>();long total=0;var iterator=program.getFunctionManager().getFunctions(true);
        while(iterator.hasNext()){Function function=iterator.next();if(matched.contains(function.getEntryPoint()))continue;
            if(total++>=offset&&rows.size()<limit)rows.add(Map.of("name",function.getName(),"address",function.getEntryPoint().toString()));}
        return Map.of("items",rows,"total",total,"complete",offset+rows.size()>=total);}
    static VTAssociation association(VTSessionDB session,JsonObject p){
        Address from=session.getSourceProgram().getAddressFactory().getAddress(text(p,"source_address")),to=session.getDestinationProgram().getAddressFactory().getAddress(text(p,"destination_address"));
        if(from==null||to==null)throw new IllegalArgumentException("Invalid VT association addresses");
        for(var set:session.getMatchSets())for(var value:set.getMatches())if(value.getSourceAddress().equals(from)&&value.getDestinationAddress().equals(to))return value.getAssociation();
        throw new IllegalArgumentException("VT association is not in this session");
    }
    static Object markup(VTAssociation association,TaskMonitor monitor)throws Exception{
        List<Object> rows=new ArrayList<>();for(var item:association.getMarkupItems(monitor)){
            Map<String,Object> row=new LinkedHashMap<>();
            row.put("type",item.getMarkupType().getDisplayName());row.put("source",item.getSourceAddress().toString());row.put("destination",item.getDestinationAddress()==null?null:item.getDestinationAddress().toString());
            row.put("source_value",Objects.toString(item.getSourceValue(),null));row.put("destination_value",Objects.toString(item.getCurrentDestinationValue(),null));
            row.put("status",item.getStatus().toString());row.put("can_apply",item.canApply());rows.add(row);}
        return Map.of("items",rows,"association_status",association.getStatus().toString(),"read_only",true);
    }
    /** Runs the named correlators in order, as AbstractGhidraVersionTrackingScript.runCorrelator does, over loaded memory. */
    static void correlate(VTSessionDB session,JsonObject p,Progress monitor)throws Exception{
        Program source=session.getSourceProgram(),destination=session.getDestinationProgram();
        var all=factories();List<String> names=new ArrayList<>();for(var item:p.getAsJsonArray("correlators"))names.add(item.getAsString());
        JsonObject given=object(p,"options");
        for(String name:names)if(!all.containsKey(name))throw new IllegalArgumentException("Unknown correlator "+name+"; version-tracking options lists them");
        for(String name:given.keySet())if(!names.contains(name))throw new IllegalArgumentException("Options for "+name+", which is not among the chosen correlators");
        int index=0;
        for(String name:names){
            index++;var factory=all.get(name);var options=options(factory,given.has(name)?given.getAsJsonObject(name):null);
            InsightWcOps.phase("correlating",Map.of("correlator",name,"index",index,"count",names.size()));
            long started=System.nanoTime();
            var set=factory.createCorrelator(source,source.getMemory().getLoadedAndInitializedAddressSet(),destination,destination.getMemory().getLoadedAndInitializedAddressSet(),options).correlate(session,monitor);
            // A cancelled correlator returns early with part of its matches; the session is not stored.
            monitor.checkCancelled();
            InsightWcOps.phase("correlated",Map.of("correlator",name,"index",index,"count",names.size(),"matches",set.getMatchCount(),"durationMs",(System.nanoTime()-started)/1_000_000));
        }
    }
    static Object run(JsonObject p)throws Exception{
        String operation=text(p,"operation"),root=text(p,"root");
        if(operation.equals("options"))return catalog();
        Object consumer=new Object();GhidraProject project=null;VTSessionDB session=null;Program source=null,destination=null;
        TaskMonitor monitor=TaskMonitor.DUMMY;
        try{
            project=operation.equals("create")?GhidraProject.createProject(root,"project",false):GhidraProject.openProject(root,"project",false);
            var data=project.getProjectData();
            if(operation.equals("create")){
                DomainFile first=data.getRootFolder().createFile("Source",Path.of(text(p,"source_snapshot")).toFile(),monitor);
                DomainFile second=data.getRootFolder().createFile("Destination",Path.of(text(p,"destination_snapshot")).toFile(),monitor);
                source=(Program)first.getDomainObject(consumer,true,false,monitor);destination=(Program)second.getDomainObject(consumer,true,false,monitor);
                session=new VTSessionDB("OwnedVersionTracking",source,destination,consumer);int transaction=session.startTransaction("Correlate owned versions");boolean committed=false;
                try{
                    try{correlate(session,p,new Progress());}
                    catch(CancelledException cancelled){throw new InsightWcOps.Refusal("failed","Version Tracking was cancelled; nothing was stored.");}
                    committed=true;
                }finally{session.endTransaction(transaction,committed);}
                data.getRootFolder().createFile("Session",session,monitor);
            }else{
                DomainFile file=data.getFile("/Session");if(file==null)throw new IllegalArgumentException("Native VT session is absent");session=(VTSessionDB)file.getDomainObject(consumer,true,false,monitor);
            }
            Object result;
            if(operation.equals("create")||operation.equals("matches"))result=matches(session,p);
            else if(operation.equals("markup"))result=markup(association(session,p),monitor);
            else if(operation.equals("decide")){
                VTAssociation value=association(session,p);String decision=text(p,"decision");int transaction=session.startTransaction("Explicit match decision");boolean committed=false,closed=false;
                try{switch(decision){case "accepted":value.setAccepted();break;case "rejected":value.setRejected();break;case "available":value.clearStatus();break;default:throw new IllegalArgumentException("Unknown match decision");}committed=true;}
                catch(Exception rejected){closed=true;session.endTransaction(transaction,false);return Map.of("state","rejected","reason","native_association_constraint");}
                finally{if(!closed)session.endTransaction(transaction,committed);}
                session.save("Explicit facade match decision",monitor);result=Map.of("source",value.getSourceAddress().toString(),"destination",value.getDestinationAddress().toString(),"status",value.getStatus().toString());
            }else throw new IllegalArgumentException("Unknown VT operation");
            return result;
        }finally{if(session!=null)session.release(consumer);if(source!=null)source.release(consumer);if(destination!=null)destination.release(consumer);if(project!=null)project.close();}
    }
}

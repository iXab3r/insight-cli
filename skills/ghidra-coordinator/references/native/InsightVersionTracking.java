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
import static ghidra.feature.vt.gui.util.VTOptionDefines.*;
import ghidra.feature.vt.api.util.VTAssociationStatusException;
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
        final java.util.concurrent.atomic.AtomicBoolean cancellation=InsightWcOps.cancel.get();
        Progress(){super(true);}
        // Ghidra 12 checks both: isCancelled() in loops, checkCancelled() (its own field, not isCancelled()) elsewhere.
        @Override public boolean isCancelled(){return (cancellation!=null&&cancellation.get())||super.isCancelled();}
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
    // AutoVersionTrackingTask 12.1.4 passes literal fallbacks to ToolOptions. These describe the
    // task (not AutoVersionTrackingScript), and never override what the installed task actually reads.
    // The remaining defaults and enum types come from Ghidra's VTOptionDefines.
    record Setting(OptionType type,Object fallback){}
    static Map<String,Setting> autoSettings(){
        Map<String,Setting> settings=new TreeMap<>();
        for(String name:List.of(RUN_EXACT_SYMBOL_OPTION,RUN_EXACT_DATA_OPTION,RUN_EXACT_FUNCTION_BYTES_OPTION,
            RUN_EXACT_FUNCTION_INST_OPTION,RUN_DUPE_FUNCTION_OPTION,RUN_REF_CORRELATORS_OPTION,APPLY_IMPLIED_MATCHES_OPTION))
            settings.put(name,new Setting(OptionType.BOOLEAN_TYPE,true));
        for(String name:List.of(CREATE_IMPLIED_MATCHES_OPTION,AUTO_CREATE_IMPLIED_MATCH))
            settings.put(name,new Setting(OptionType.BOOLEAN_TYPE,false));
        for(String name:List.of(APPLY_FUNCTION_NAME_ON_ACCEPT,APPLY_DATA_NAME_ON_ACCEPT,DISPLAY_APPLY_MARKUP_OPTIONS))
            settings.put(name,new Setting(OptionType.BOOLEAN_TYPE,null));
        Map.of(SYMBOL_CORRELATOR_MIN_LEN_OPTION,3,DATA_CORRELATOR_MIN_LEN_OPTION,5,FUNCTION_CORRELATOR_MIN_LEN_OPTION,10,
            DUPE_FUNCTION_CORRELATOR_MIN_LEN_OPTION,25,MIN_VOTES_OPTION,2,MAX_CONFLICTS_OPTION,2)
            .forEach((name,n)->settings.put(name,new Setting(OptionType.INT_TYPE,n)));
        settings.put(REF_CORRELATOR_MIN_SCORE_OPTION,new Setting(OptionType.DOUBLE_TYPE,0.95));
        settings.put(REF_CORRELATOR_MIN_CONF_OPTION,new Setting(OptionType.DOUBLE_TYPE,10.0));
        settings.put(FUNCTION_NAME,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_FUNCTION_NAME));
        settings.put(FUNCTION_RETURN_TYPE,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_FUNCTION_RETURN_TYPE));
        settings.put(LABELS,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_LABELS));
        settings.put(PLATE_COMMENT,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_PLATE_COMMENTS));
        settings.put(PRE_COMMENT,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_PRE_COMMENTS));
        settings.put(END_OF_LINE_COMMENT,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_EOL_COMMENTS));
        settings.put(REPEATABLE_COMMENT,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_REPEATABLE_COMMENTS));
        settings.put(POST_COMMENT,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_POST_COMMENTS));
        settings.put(DATA_MATCH_DATA_TYPE,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_DATA_MATCH_DATA_TYPE));
        settings.put(FUNCTION_SIGNATURE,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_FUNCTION_SIGNATURE));
        settings.put(CALLING_CONVENTION,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_CALLING_CONVENTION));
        settings.put(INLINE,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_INLINE));
        settings.put(NO_RETURN,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_NO_RETURN));
        settings.put(PARAMETER_DATA_TYPES,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_PARAMETER_DATA_TYPES));
        settings.put(PARAMETER_NAMES,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_PARAMETER_NAMES));
        settings.put(HIGHEST_NAME_PRIORITY,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_HIGHEST_NAME_PRIORITY));
        settings.put(PARAMETER_COMMENTS,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_PARAMETER_COMMENTS));
        settings.put(VAR_ARGS,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_VAR_ARGS));
        settings.put(CALL_FIXUP,new Setting(OptionType.ENUM_TYPE,DEFAULT_OPTION_FOR_CALL_FIXUP));
        settings.put(PARAMETER_NAMES_REPLACE_IF_SAME_PRIORITY,new Setting(OptionType.BOOLEAN_TYPE,DEFAULT_OPTION_FOR_PARAMETER_NAMES_REPLACE_IF_SAME_PRIORITY));
        settings.put(IGNORE_INCOMPLETE_MARKUP_ITEMS,new Setting(OptionType.BOOLEAN_TYPE,DEFAULT_OPTION_FOR_IGNORE_INCOMPLETE_MARKUP_ITEMS));
        settings.put(IGNORE_EXCLUDED_MARKUP_ITEMS,new Setting(OptionType.BOOLEAN_TYPE,DEFAULT_OPTION_FOR_IGNORE_EXCLUDED_MARKUP_ITEMS));
        settings.put(USE_NAMESPACE_FUNCTIONS,new Setting(OptionType.BOOLEAN_TYPE,DEFAULT_OPTION_FOR_NAMESPACE_FUNCTIONS));
        return settings;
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
        Map<String,Object> details=new TreeMap<>();
        autoSettings().forEach((name,s)->details.put(name,described(s.fallback(),s.type())));
        return Map.of("correlators",correlators,"auto_version_tracking_options",details.keySet(),
            "auto_version_tracking_details",details,"defaults","AutoVersionTrackingTask 12.1.4 and VTOptionDefines. Missing defaults are unknown. Only options read by the running task appear in apply results.");
    }
    /** One caller value as the type Ghidra asks for; an enum by the name of one of its constants. */
    @SuppressWarnings({"unchecked","rawtypes"})
    static Object value(String name,JsonElement raw,OptionType type,Object fallback){
        if(raw==null||!raw.isJsonPrimitive())throw new IllegalArgumentException("Option "+name+" needs a boolean, number or string");
        var p=raw.getAsJsonPrimitive();
        try{
            if(switch(type){
                case INT_TYPE,LONG_TYPE,DOUBLE_TYPE,FLOAT_TYPE->!p.isNumber()||!Double.isFinite(p.getAsDouble());
                case STRING_TYPE,ENUM_TYPE->!p.isString();
                default->false;
            })throw new IllegalArgumentException();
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
        final Map<String,Object> given=new HashMap<>(),used=new TreeMap<>();
        AutoOptions(JsonObject input){
            super("Version Tracking");
            // Ghidra may catch a conversion error inside a markup task. Convert before starting any transaction.
            var known=autoSettings();
            for(var entry:input.entrySet()){
                String name=entry.getKey();var setting=known.get(name);
                if(setting==null)throw new IllegalArgumentException("Unknown Auto Version Tracking option "+name+"; version-tracking options lists them");
                given.put(name,value(name,entry.getValue(),setting.type(),setting.fallback()));
            }
        }
        Object read(String name,Object fallback){
            Object chosen=given.getOrDefault(name,fallback);
            used.put(name,chosen instanceof Enum<?> choice?choice.name():chosen);return chosen;
        }
        @Override public boolean getBoolean(String name,boolean fallback){return (Boolean)read(name,fallback);}
        @Override public int getInt(String name,int fallback){return (Integer)read(name,fallback);}
        @Override public double getDouble(String name,double fallback){return (Double)read(name,fallback);}
        @SuppressWarnings("unchecked")
        @Override public <T extends Enum<T>> T getEnum(String name,T fallback){return (T)read(name,fallback);}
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
        var options=new AutoOptions(object(p,"options"));
        Object consumer=new Object();Progress monitor=new Progress();
        try{
            monitor.checkCancelled();
            var project=GhidraProject.createProject(root,"source",true);
            try(AutoCloseable close=project::close){
                DomainFile file=project.getProjectData().getRootFolder().createFile("Source",Path.of(sourceSnapshot).toFile(),monitor);
                var source=(Program)file.getDomainObject(consumer,true,false,monitor);
                try(AutoCloseable release=()->source.release(consumer)){
                    monitor.checkCancelled();
                    var session=new VTSessionDB("Auto Version Tracking",source,destination,consumer);
                    try(AutoCloseable end=()->session.release(consumer)){
                        var task=new AutoVersionTrackingTask(session,options);
                        task.run(monitor);
                        // Auto VT commits work already performed on cancellation.
                        InsightWcOps.save(destination,"Auto Version Tracking");
                        Map<String,Object> result=new LinkedHashMap<>();
                        result.put("options",options.used);result.put("status",task.getStatusMsg());
                        if(monitor.isCancelled()||task.getStatusMsg()==null){result.put("cancelled",true);return result;}
                        result.put("source",source.getName());result.put("sourceFunctions",source.getFunctionManager().getFunctionCount());
                        result.put("destinationFunctions",destination.getFunctionManager().getFunctionCount());
                        List<Object> sets=new ArrayList<>();
                        for(var set:session.getMatchSets())sets.add(Map.of("correlator",set.getProgramCorrelatorInfo().getName(),"matches",set.getMatchCount()));
                        result.put("matchSets",sets);
                        if(!summary(p))associationCounts(session,result,monitor);
                        return result;
                    }
                }
            }
        }catch(CancelledException cancelled){
            if(cancelled.getSuppressed().length>0)throw cancelled;
            return Map.of("cancelled",true,"options",options.used);
        }
    }
    static boolean summary(JsonObject p){return p.has("summary")&&p.get("summary").getAsBoolean();}
    static void associationCounts(VTSessionDB session,Map<String,Object> result,Progress monitor){
        List<Object> errors=new ArrayList<>();int accepted=0,applied=0;boolean known=true;
        for(var association:session.getAssociationManager().getAssociations()){
            if(monitor.isCancelled()){result.put("cancelled",true);return;}
            if(association.getStatus()!=VTAssociationStatus.ACCEPTED)continue;
            accepted++;
            // The GUI's MatchStatusUpdaterAssociationHook requires a VTController. Headless bits can be uninitialized.
            var markup=association.getMarkupStatus();
            if(!markup.isInitialized()){known=false;continue;}
            if(markup.hasAppliedMarkup())applied++;
            if(markup.hasErrors())errors.add(Map.of("source",association.getSourceAddress().toString(),"destination",association.getDestinationAddress().toString()));
        }
        result.put("accepted",accepted);result.put("markupStatusKnown",known);
        if(known)result.put("withAppliedMarkup",applied);
        if(known||!errors.isEmpty())result.put("markupErrors",errors);
    }
    static String text(JsonObject p,String key){return p.has(key)?p.get(key).getAsString():"";}
    static Map<String,Object> match(VTMatch value){var association=value.getAssociation();return Map.of("set_id",value.getMatchSet().getID(),
        "source",value.getSourceAddress().toString(),"destination",value.getDestinationAddress().toString(),
        "similarity",value.getSimilarityScore().getScore(),"confidence",value.getConfidenceScore().getScore(),
        "status",association.getStatus().toString(),"type",association.getType().toString(),"markup_status",association.getMarkupStatus().toString());}
    /** One page of matches and of each unmatched list: `offset` and `limit` apply to each of them. */
    static Object matches(VTSessionDB session,JsonObject p,Progress monitor)throws CancelledException{
        long limit=p.has("limit")?p.get("limit").getAsLong():100,offset=p.has("offset")?p.get("offset").getAsLong():0,total=0;List<Object> rows=new ArrayList<>(),sets=new ArrayList<>();Set<Address> sourceMatches=new HashSet<>(),destinationMatches=new HashSet<>();
        for(var set:session.getMatchSets()){
            int count=set.getMatchCount();
            sets.add(Map.of("id",set.getID(),"correlator",set.getProgramCorrelatorInfo().getName(),"count",count));
            monitor.checkCancelled();
            if(summary(p)){total+=count;continue;}
            for(var value:set.getMatches()){monitor.checkCancelled();sourceMatches.add(value.getSourceAddress());destinationMatches.add(value.getDestinationAddress());if(total++<offset)continue;if(rows.size()<limit)rows.add(match(value));}}
        if(summary(p))return Map.of("match_sets",sets,"total",total);
        return Map.of("match_sets",sets,"items",rows,"total",total,"offset",offset,"limit",limit,"complete",offset+rows.size()>=total,
            "unmatched_source",unmatched(session.getSourceProgram(),sourceMatches,offset,limit,monitor),"unmatched_destination",unmatched(session.getDestinationProgram(),destinationMatches,offset,limit,monitor),
            "score_semantics","Native VT scores are correlator-specific, not calibrated probabilities. Unmatched means no association from these configured correlators, not proof of no equivalent function.");
    }
    /** A page of the functions of `program` no correlator associated. */
    static Object unmatched(Program program,Set<Address> matched,long offset,long limit,Progress monitor)throws CancelledException{List<Object> rows=new ArrayList<>();long total=0;var iterator=program.getFunctionManager().getFunctions(true);
        while(iterator.hasNext()){monitor.checkCancelled();Function function=iterator.next();if(matched.contains(function.getEntryPoint()))continue;
            if(total++>=offset&&rows.size()<limit)rows.add(Map.of("name",function.getName(),"address",function.getEntryPoint().toString()));}
        return Map.of("items",rows,"total",total,"complete",offset+rows.size()>=total);}
    static VTAssociation association(VTSessionDB session,JsonObject p){
        Address from=session.getSourceProgram().getAddressFactory().getAddress(text(p,"source_address")),to=session.getDestinationProgram().getAddressFactory().getAddress(text(p,"destination_address"));
        if(from==null||to==null)throw new IllegalArgumentException("Invalid VT association addresses");
        var association=session.getAssociationManager().getAssociation(from,to);
        if(association!=null)return association;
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
        Object consumer=new Object();Progress monitor=new Progress();
        boolean create=operation.equals("create");
        var project=create?GhidraProject.createProject(root,"project",false):GhidraProject.openProject(root,"project",false);
        try(AutoCloseable close=project::close){
            var data=project.getProjectData();
            if(create){
                var folder=data.getRootFolder();
                DomainFile first=folder.createFile("Source",Path.of(text(p,"source_snapshot")).toFile(),monitor);
                DomainFile second=folder.createFile("Destination",Path.of(text(p,"destination_snapshot")).toFile(),monitor);
                var source=(Program)first.getDomainObject(consumer,true,false,monitor);
                try(AutoCloseable releaseSource=()->source.release(consumer)){
                    var destination=(Program)second.getDomainObject(consumer,true,false,monitor);
                    try(AutoCloseable releaseDestination=()->destination.release(consumer)){
                        var session=new VTSessionDB("OwnedVersionTracking",source,destination,consumer);
                        try(AutoCloseable releaseSession=()->session.release(consumer)){
                            try(var tx=session.openTransaction("Correlate owned versions")){
                                tx.abortOnClose();
                                correlate(session,p,monitor);
                                tx.commitOnClose();
                            }
                            folder.createFile("Session",session,monitor);
                            return matches(session,p,monitor);
                        }
                    }
                }
            }
            DomainFile file=data.getFile("/Session");
            if(file==null)throw new IllegalArgumentException("Native VT session is absent");
            var session=(VTSessionDB)file.getDomainObject(consumer,true,false,monitor);
            try(AutoCloseable release=()->session.release(consumer)){
                return switch(operation){
                    case "matches"->matches(session,p,monitor);
                    case "markup"->markup(association(session,p),monitor);
                    case "decide"->decide(session,p,monitor);
                    default->throw new IllegalArgumentException("Unknown VT operation");
                };
            }
        }catch(CancelledException cancelled){
            if(cancelled.getSuppressed().length>0)throw cancelled;
            throw new InsightWcOps.Refusal("failed",operation.equals("create")?"Version Tracking was cancelled; nothing was stored.":"Version Tracking was cancelled.");
        }
    }
    static Object decide(VTSessionDB session,JsonObject p,Progress monitor)throws Exception{
        VTAssociation value=association(session,p);
        try(var tx=session.openTransaction("Explicit match decision")){
            tx.abortOnClose();
            try{
                switch(text(p,"decision")){
                    case "accepted"->value.setAccepted();
                    case "rejected"->value.setRejected();
                    case "available"->value.clearStatus();
                    default->throw new IllegalArgumentException("Unknown match decision");
                }
            }catch(VTAssociationStatusException rejected){
                return Map.of("state","rejected","reason","native_association_constraint","message",rejected.toString());
            }
            tx.commitOnClose();
        }
        session.save("Explicit facade match decision",monitor);
        return Map.of("source",value.getSourceAddress().toString(),"destination",value.getDestinationAddress().toString(),"status",value.getStatus().toString());
    }
}

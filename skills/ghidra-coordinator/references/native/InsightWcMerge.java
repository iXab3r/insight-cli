/*
 * Headless orchestration around the stock Ghidra 12.1.2 merge manager for working copies (#161).
 * Orchestration derives from Ghidra's MergeManager.java,
 * Copyright National Security Agency, licensed under Apache-2.0.
 * The stock superclass creates and orders all native resolvers. No merge algorithm or
 * category selection lives here: a conflict that needs a decision aborts the merge.
 */
import java.util.*;
import javax.swing.JComponent;
import ghidra.app.merge.*;
import ghidra.app.merge.listing.ListingMergeManager;
import ghidra.app.merge.tool.ListingMergePanel;
import ghidra.framework.Log4jErrorLogger;
import ghidra.framework.model.DomainObject;
import ghidra.framework.plugintool.ModalPluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.program.model.symbol.Symbol;
import ghidra.util.HelpLocation;
import ghidra.util.Msg;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public class InsightWcMerge extends ProgramMultiUserMergeManager {
    /** A native conflict that Ghidra would ask a person to decide. */
    public static final class Unresolved extends RuntimeException {
        Unresolved(String category) { super(category); }
    }
    /**
     * What Ghidra reports during a merge. Its mergers report an edit they could not apply as an error and go on, so an
     * error, or a listing item it could not apply, refuses the merge. The rest (an item merged under another name) is a note.
     */
    private static final class Reported {
        final List<String> missing=new ArrayList<>(),notes=new ArrayList<>();
        void refuse(){if(!missing.isEmpty())throw new Unresolved(String.join("; ",missing));}
    }
    private static final ThreadLocal<Reported> reported=new ThreadLocal<>();
    // Without a display Ghidra's message windows are log errors.
    private static final Log4jErrorLogger LOGGER=new Log4jErrorLogger(){
        private void missing(Object message){var now=reported.get();if(now!=null)now.missing.add(plain(String.valueOf(message)));}
        @Override public void error(Object origin,Object message){super.error(origin,message);missing(message);}
        @Override public void error(Object origin,Object message,Throwable cause){super.error(origin,message,cause);missing(message);}
    };
    private static String plain(String text){return text.replaceAll("<[^>]*>"," ").replaceAll("&nbsp;"," ").replaceAll("\\s+"," ").trim();}
    /** Ghidra's merge with its window, refused like the headless one when it leaves out an edit no conflict was shown for. */
    static final class Window extends ProgramMultiUserMergeManager {
        private final Program[] versions;
        Window(Program result,Program mine,Program original,Program latest,ProgramChangeSet latestChanges,ProgramChangeSet myChanges){
            super(result,mine,original,latest,latestChanges,myChanges);versions=new Program[]{result,mine,original,latest};
        }
        @Override public boolean merge(TaskMonitor monitor)throws CancelledException {
            if(!super.merge(monitor))return false;
            merged(versions[0],leftOut(versions[0],versions[1],versions[2],versions[3]));return true;
        }
    }
    private static void merged(Program result,List<String> notes){
        InsightWcOps.merged.set(new InsightWcOps.Merged(((ghidra.framework.data.DomainObjectAdapterDB)result).isChanged(),notes));
    }
    private static String describe(JComponent component){
        StringBuilder text=new StringBuilder();ArrayDeque<java.awt.Component> pending=new ArrayDeque<>();pending.add(component);
        while(!pending.isEmpty()){
            var c=pending.removeFirst();String value=null;
            if(c instanceof JComponent part&&part.getBorder() instanceof javax.swing.border.TitledBorder border&&border.getTitle()!=null)text.append(' ').append(plain(border.getTitle())).append(':');
            if(c instanceof javax.swing.JLabel label)value=label.getText();
            else if(c instanceof javax.swing.text.JTextComponent field)value=field.getText();
            else if(c instanceof javax.swing.JRadioButton||c instanceof javax.swing.JCheckBox)value=((javax.swing.AbstractButton)c).getText();
            if(value!=null&&!value.isBlank())text.append(' ').append(plain(value));
            if(c instanceof java.awt.Container container){var parts=container.getComponents();for(int i=parts.length;i-->0;)pending.addFirst(parts[i]);}
        }
        // The choices as Ghidra words them: `Checked Out` is this copy, `Latest` the published version, `Original` their base.
        String choices=text.toString().replaceAll(" Use the selected option for resolving all remaining .*? conflicts(?: where [^.]*)?\\.","");
        return choices.length()>1500?choices.substring(0,1500)+"...":choices;
    }
    private final Program[] versions;
    public InsightWcMerge(Program result, Program mine, Program original, Program latest,
            ProgramChangeSet latestChanges, ProgramChangeSet myChanges) {
        super(result, mine, original, latest, latestChanges, myChanges);
        versions=new Program[]{mine,latest,original,result};
    }
    @Override public boolean merge(TaskMonitor monitor) throws CancelledException {
        if (!java.awt.GraphicsEnvironment.isHeadless()) throw new IllegalStateException("Headless native merge only");
        if(InsightWcOps.noMerge.get())throw new InsightWcOps.LostEdits();
        Msg.setErrorLogger(LOGGER);var messages=new Reported();reported.set(messages);
        try{resolve(monitor,messages);}finally{reported.remove();}
        messages.notes.addAll(leftOut(versions[3],versions[0],versions[2],versions[1]));
        merged(versions[3],messages.notes);
        mergeCompleted=true;
        return true;
    }
    private void resolve(TaskMonitor monitor,Reported messages) throws CancelledException {
        for (currentIndex=0; currentIndex<mergeResolvers.length; currentIndex++) {
            monitor.checkCancelled();
            MergeResolver resolver=mergeResolvers[currentIndex];
            String name=resolver.getClass().getName();long started=System.nanoTime();
            InsightWcOps.phase("resolver",Map.of("resolver",name));
            try { resolver.merge(monitor);messages.refuse(); }
            catch (Exception e) {
                if(!(e instanceof Unresolved))messages.refuse();
                var fields=InsightWcOps.errorFields(e);fields.put("resolver",name);
                fields.put("durationMs",(System.nanoTime()-started)/1_000_000);InsightWcOps.phase("resolverFailed",fields);
                if(e instanceof CancelledException cancelled)throw cancelled;
                if(e instanceof RuntimeException runtime)throw runtime;
                throw new IllegalStateException("Native resolver failed: "+resolver.getName(),e);
            }
            InsightWcOps.phase("resolverDone",Map.of("resolver",name,"durationMs",(System.nanoTime()-started)/1_000_000));
        }
    }
    private static Set<String> equates(Program program){
        var found=new TreeSet<String>();
        for(var all=program.getEquateTable().getEquates();all.hasNext();){
            var equate=all.next();String value=equate.getName()+" = "+equate.getValue();
            var references=equate.getReferences();if(references.length==0)found.add(value);
            for(var at:references)found.add(value+" at "+at.getAddress()+(at.getOpIndex()<0?" hash "+at.getDynamicHashValue():" operand "+at.getOpIndex()));
        }
        return found;
    }
    private static Set<String> propertyMaps(Program program){
        var found=new TreeSet<String>();program.getUsrPropertyManager().propertyManagers().forEachRemaining(found::add);return found;
    }
    /**
     * What Ghidra's mergers do not carry: equates they reach only through a changed operand (not a renamed one, nor one the
     * decompiler placed), the deletion of a property map, a tag deleted and made again, and tags and comments of external
     * functions. Only the property maps are settled here. Leaving an edit of the copy out silently would lose it, and
     * taking the copy's equates at an operand can drop one the latest version renamed. Answers what was left out without
     * harm.
     */
    static List<String> leftOut(Program result,Program mine,Program original,Program latest){
        var notes=new ArrayList<String>();
        Set<String> before=equates(original),now=equates(mine),theirs=equates(latest);
        if(!before.equals(now)){
            Set<String> merged=equates(result);
            // An equate nothing refers to is a mere name: often what is left after its last use was changed.
            var unused=new TreeSet<>(now);unused.removeAll(before);unused.removeAll(merged);unused.removeIf(e->e.contains(" at "));
            unused.removeIf(e->before.stream().anyMatch(was->was.startsWith(e+" at ")));
            if(!unused.isEmpty())notes.add("Ghidra's merge does not carry equates nothing refers to: "+some(unused));
            for(var all:List.of(before,now,theirs))all.removeIf(e->!e.contains(" at "));
            String copy=notCarried(before,now,merged),published=notCarried(before,theirs,merged);
            if(!copy.isEmpty())throw new Unresolved("Ghidra's merge does not carry these equate changes of the copy:"+copy+AGAIN);
            if(!published.isEmpty())throw new Unresolved("The equate changes of the copy would undo these published ones:"+published+
                ". Undo the copy's equate changes at these places and merge again");
        }
        var empty=propertyMaps(mine);empty.removeAll(propertyMaps(original));empty.removeAll(propertyMaps(result));
        if(!empty.isEmpty())notes.add("Ghidra's merge does not carry property maps without values: "+some(empty));
        // Ghidra's merge knows values of property maps, not the deletion of a map; and taking any property the copy set at an
        // address takes all of them there, also those of a map the latest version deleted.
        for(Program side:List.of(mine,latest)){
            Program other=side==mine?latest:mine;
            var deleted=propertyMaps(original);deleted.removeAll(propertyMaps(side));deleted.retainAll(propertyMaps(result));
            if(deleted.isEmpty())continue;
            var changed=new TreeSet<String>(deleted);changed.removeIf(name->values(other,name).equals(values(original,name)));
            if(!changed.isEmpty())throw new Unresolved((side==mine?"The copy deleted property maps the published version changed: ":
                "The copy changed property maps the published version deleted: ")+some(changed));
            int transaction=result.startTransaction("Deleted property maps");
            try{for(String name:deleted)result.getUsrPropertyManager().removePropertyMap(name);}finally{result.endTransaction(transaction,true);}
        }
        // Ghidra records the replacement of a type by another existing one as a consequence, not as a change of the copy.
        var replaced=new TreeSet<String>();var types=original.getDataTypeManager();
        for(var all=types.getAllDataTypes();all.hasNext();){
            var type=all.next();if(type instanceof ghidra.program.model.data.Pointer||type instanceof ghidra.program.model.data.Array||type instanceof ghidra.program.model.data.BuiltInDataType)continue;
            long id=types.getID(type);
            if(mine.getDataTypeManager().getDataType(id)==null&&latest.getDataTypeManager().getDataType(id)!=null&&result.getDataTypeManager().getDataType(id)!=null)replaced.add(type.getPathName());
        }
        if(!replaced.isEmpty())notes.add("Ghidra's merge does not carry the replacement of a type by another one that already existed. These types are back, with their uses: "+
            some(replaced)+". Replace them again and merge at once");
        var remade=new TreeSet<String>();var were=original.getFunctionManager().getFunctionTagManager();
        for(var tag:mine.getFunctionManager().getFunctionTagManager().getAllFunctionTags())
            if(were.getFunctionTag(tag.getId())==null&&result.getFunctionManager().getFunctionTagManager().getFunctionTag(tag.getName())==null)remade.add(tag.getName());
        if(!remade.isEmpty())throw new Unresolved("Ghidra's merge does not carry function tags deleted and made again under the same name: "+some(remade)+AGAIN);
        var externals=new TreeSet<String>();
        for(Function at:mine.getFunctionManager().getExternalFunctions()){
            Symbol old=original.getSymbolTable().getSymbol(at.getSymbol().getID());
            Function was=old!=null&&old.getObject() instanceof Function function&&function.isExternal()?function:null;
            if(described(at).equals(was==null?"":described(was)))continue;
            Function merged=external(result,at.getName(true));
            if(merged==null||!described(merged).equals(described(at)))externals.add(at.getName(true));
        }
        if(!externals.isEmpty())throw new Unresolved("Ghidra's merge does not carry the comment and tags of external functions: "+some(externals)+AGAIN);
        return notes;
    }
    private static Map<String,String> values(Program program,String map){
        var found=new TreeMap<String,String>();var from=program.getUsrPropertyManager().getPropertyMap(map);
        if(from!=null)for(var all=from.getPropertyIterator();all.hasNext();){var at=all.next();found.put(at.toString(),String.valueOf(from.get(at)));}
        return found;
    }
    private static Function external(Program program,String name){
        for(Function at:program.getFunctionManager().getExternalFunctions())if(at.getName(true).equals(name))return at;return null;
    }
    private static String described(Function at){
        String tags=at.getTags().stream().map(FunctionTag::getName).sorted().collect(java.util.stream.Collectors.joining(","));
        return Objects.requireNonNullElse(at.getComment(),"")+(tags.isEmpty()?"":" ["+tags+"]");
    }
    private static String notCarried(Set<String> before,Set<String> after,Set<String> merged){
        var added=new TreeSet<>(after);added.removeAll(before);added.removeAll(merged);
        var removed=new TreeSet<>(before);removed.removeAll(after);removed.retainAll(merged);
        return (added.isEmpty()?"":" added "+some(added))+(removed.isEmpty()?"":" removed "+some(removed));
    }
    private static final String AGAIN=". Undo them, merge, make them again and merge at once: they are published when no other version came in between.";
    private static String some(Set<String> items){
        return items.stream().limit(5).collect(java.util.stream.Collectors.joining(", "))+(items.size()>5?" and "+(items.size()-5)+" more":"");
    }
    /** The conflict as an agent needs it: its kind, its place by address and name, and the choices Ghidra would offer. */
    private Unresolved listing(Address... places){
        var manager=mergeResolvers[currentIndex] instanceof ListingMergeManager listing?listing:null;
        var text=new StringBuilder(manager==null?"listing":manager.getConflictType()).append(" conflict");
        for(int i=0;i<places.length;i++){
            Address at=places[i];if(at==null)continue;
            if(at.isMemoryAddress())text.append(" at ").append(at);
            // A one-place conflict names the listing address; with four places they are result, latest, mine and original.
            var tables=places.length==1?List.of(versions):List.of(versions[i==2?0:i==3?2:1]);
            for(Program program:tables){
                Symbol symbol=at.isMemoryAddress()||at.isExternalAddress()?program.getSymbolTable().getPrimarySymbol(at):null;
                if(symbol==null)continue;
                Symbol was=places.length==1&&at.isMemoryAddress()?versions[2].getSymbolTable().getPrimarySymbol(at):null;
                text.append(" (").append(symbol.getName(true)).append(was==null||was.getName(true).equals(symbol.getName(true))?"":", originally "+was.getName(true)).append(')');break;
            }
            break;
        }
        var panel=manager==null?null:manager.getConflictPanel();
        if(panel!=null){String choices=describe(panel);if(!choices.isBlank())text.append(':').append(choices);}
        return new Unresolved(text.toString());
    }
    @Override protected MergeManagerPlugin createMergeManagerPlugin(ModalPluginTool t,MergeManager m,DomainObject d) { throw new IllegalStateException("GUI forbidden"); }
    @Override protected void initializeMerge() { throw new IllegalStateException("GUI forbidden"); }
    @Override protected void cleanupMerge() {}
    public ListingMergePanel getListingMergePanel() { return null; }
    public boolean isShowListingPanel() { return false; }
    public boolean isMergeToolVisible() { return false; }
    public boolean isShowingListingMergePanel() { return false; }
    public void removeListingMergePanel() {}
    public void refreshListingMergePanel(Address r,Address l,Address m,Address o) {}
    public void showListingMergePanel(Address a) { throw listing(a); }
    public void showListingMergePanel(Address r,Address l,Address m,Address o) { throw listing(r,l,m,o); }
    @Override public void showComponent(JComponent component,String id,HelpLocation help) {
        if(component!=null) throw new Unresolved((id==null?"conflict":id)+":"+describe(component));
    }
    @Override public void showDefaultMergePanel(String description) {}
    @Override public void setApplyEnabled(boolean enabled) {}
    @Override public void clearStatusText() {}
    @Override public void setStatusText(String text) {
        var now=reported.get();if(now!=null)(text.contains("Diff/Merge can't apply")?now.missing:now.notes).add(plain(text));
    }
    @Override public void showMonitorComponent(boolean visible) {}
    @Override public void showProgressIcon(boolean visible) {}
    @Override public void removeComponent(JComponent component) {}
    @Override public void waitForInput() { throw new Unresolved("input"); }
    @Override public void setInProgress(String[] phase) {}
    @Override public void setCompleted(String[] phase) {}
    @Override public void updateProgress(int percentage) {}
    @Override public void updateProgress(int percentage,String message) {}
    @Override public void updateProgress(String message) {}
}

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
    private static String describe(JComponent component){
        StringBuilder text=new StringBuilder();ArrayDeque<java.awt.Component> pending=new ArrayDeque<>();pending.add(component);
        while(!pending.isEmpty()){
            var c=pending.removeFirst();String value=null;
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
        Msg.setErrorLogger(LOGGER);var messages=new Reported();reported.set(messages);
        try{resolve(monitor,messages);}finally{reported.remove();}
        leftOut(monitor);
        InsightWcOps.merged.set(new InsightWcOps.Merged(((ghidra.framework.data.DomainObjectAdapterDB)versions[3]).isChanged(),messages.notes));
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
     * What Ghidra's mergers do not carry: equates they reach only through a changed operand (not a renamed or unused one,
     * nor one the decompiler placed), and a deleted property map. Leaving the copy's edit out silently would lose it.
     */
    private void leftOut(TaskMonitor monitor) throws CancelledException {
        Program mine=versions[0],original=versions[2];
        Set<String> before=equates(original),now=equates(mine);
        if(!before.equals(now)){
            Set<String> merged=equates(versions[3]);
            var added=new TreeSet<>(now);added.removeAll(before);added.removeAll(merged);
            var removed=new TreeSet<>(before);removed.removeAll(now);removed.retainAll(merged);
            if(!added.isEmpty()||!removed.isEmpty())throw new Unresolved("Ghidra's merge does not carry these equate changes of the copy:"+
                (added.isEmpty()?"":" added "+some(added))+(removed.isEmpty()?"":" removed "+some(removed))+AGAIN);
        }
        var dropped=propertyMaps(original);dropped.removeAll(propertyMaps(mine));dropped.retainAll(propertyMaps(versions[3]));
        if(!dropped.isEmpty())throw new Unresolved("Ghidra's merge does not carry the deletion of property maps: "+some(dropped)+AGAIN);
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
                if(symbol!=null){text.append(" (").append(symbol.getName(true)).append(')');break;}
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

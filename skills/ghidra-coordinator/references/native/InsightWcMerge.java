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
import ghidra.app.merge.tool.ListingMergePanel;
import ghidra.framework.model.DomainObject;
import ghidra.framework.plugintool.ModalPluginTool;
import ghidra.program.model.address.Address;
import ghidra.program.model.listing.*;
import ghidra.util.HelpLocation;
import ghidra.util.exception.CancelledException;
import ghidra.util.task.TaskMonitor;

public class InsightWcMerge extends ProgramMultiUserMergeManager {
    /** A native conflict that Ghidra would ask a person to decide. */
    public static final class Unresolved extends RuntimeException {
        Unresolved(String category) { super(category); }
    }
    private static String describe(JComponent component){
        StringBuilder text=new StringBuilder();ArrayDeque<java.awt.Component> pending=new ArrayDeque<>();pending.add(component);
        while(!pending.isEmpty()){
            var c=pending.removeFirst();String value=null;
            if(c instanceof javax.swing.JLabel label)value=label.getText();
            else if(c instanceof javax.swing.text.JTextComponent field)value=field.getText();
            if(value!=null&&!value.isBlank())text.append(' ').append(value.replaceAll("<[^>]*>"," ").replaceAll("\\s+"," ").trim());
            if(c instanceof java.awt.Container container)pending.addAll(Arrays.asList(container.getComponents()));
        }
        return text.toString();
    }
    public InsightWcMerge(Program result, Program mine, Program original, Program latest,
            ProgramChangeSet latestChanges, ProgramChangeSet myChanges) {
        super(result, mine, original, latest, latestChanges, myChanges);
    }
    @Override public boolean merge(TaskMonitor monitor) throws CancelledException {
        if (!java.awt.GraphicsEnvironment.isHeadless()) throw new IllegalStateException("Headless native merge only");
        for (currentIndex=0; currentIndex<mergeResolvers.length; currentIndex++) {
            monitor.checkCancelled();
            MergeResolver resolver=mergeResolvers[currentIndex];
            String name=resolver.getClass().getName();long started=System.nanoTime();
            InsightWcOps.phase("resolver",Map.of("resolver",name));
            try { resolver.merge(monitor); }
            catch (Exception e) {
                var fields=InsightWcOps.errorFields(e);fields.put("resolver",name);
                fields.put("durationMs",(System.nanoTime()-started)/1_000_000);InsightWcOps.phase("resolverFailed",fields);
                if(e instanceof CancelledException cancelled)throw cancelled;
                if(e instanceof RuntimeException runtime)throw runtime;
                throw new IllegalStateException("Native resolver failed: "+resolver.getName(),e);
            }
            InsightWcOps.phase("resolverDone",Map.of("resolver",name,"durationMs",(System.nanoTime()-started)/1_000_000));
        }
        mergeCompleted=true;
        return true;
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
    public void showListingMergePanel(Address a) { throw new Unresolved("listing conflict at "+a); }
    public void showListingMergePanel(Address r,Address l,Address m,Address o) { throw new Unresolved("listing conflict at "+r); }
    @Override public void showComponent(JComponent component,String id,HelpLocation help) {
        if(component!=null) throw new Unresolved((id==null?"conflict":id)+":"+describe(component));
    }
    @Override public void showDefaultMergePanel(String description) {}
    @Override public void setApplyEnabled(boolean enabled) {}
    @Override public void clearStatusText() {}
    @Override public void setStatusText(String text) {}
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

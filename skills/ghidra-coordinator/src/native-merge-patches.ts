import {createHash} from 'node:crypto';
import {readFile} from 'node:fs/promises';
import {join} from 'node:path';
import {fileURLToPath} from 'node:url';
import * as zip from 'yauzl';
import {fail} from './model.js';

/** Version-pinned upstream display/entry adapters and native compatibility fixes.
 * Ghidra still creates/orders every resolver. No coordinator object merge lives here. */
const pins=[
 ['Features/Base','ghidra/app/merge/listing/ListingMergeManager.java'],
 ['Framework/Project','ghidra/framework/data/GhidraFileData.java'],
 ['Features/Base','ghidra/app/merge/listing/ProgramContextMergeManager.java'],
 ['Features/Base','ghidra/app/merge/listing/RegisterMergeManager.java'],
 ['Features/Base','ghidra/app/merge/listing/AbstractListingMerger.java'],
 ['Features/Base','ghidra/app/merge/listing/ExternalFunctionMerger.java'],
 ['Features/Base','ghidra/app/merge/listing/ExternalProgramMerger.java'],
 ['Features/Base','ghidra/app/merge/listing/AbstractFunctionMerger.java'],
 ['Features/Base','ghidra/app/merge/listing/FunctionMerger.java'],
 ['Features/Base','ghidra/app/merge/listing/SymbolMerger.java'],
 ['Features/Base','ghidra/app/merge/listing/FunctionTagListingMerger.java'],
 ['Features/Base','ghidra/app/merge/memory/MemoryMergeManager.java'],
] as const;
async function entry(archive:string,name:string):Promise<string>{
 const file=await new Promise<zip.ZipFile>((ok,bad)=>zip.open(archive,{lazyEntries:true},(e,z)=>e?bad(e):ok(z!)));
 return new Promise((ok,bad)=>{
  let found=false;const failed=(error:unknown)=>{file.close();bad(error);};file.on('error',failed);
  file.on('end',()=>{if(!found)failed(new Error('Pinned native source is absent'));});
  file.on('entry',(item:zip.Entry)=>{
   if(item.fileName!==name){file.readEntry();return;}found=true;
   file.openReadStream(item,(error,stream)=>{if(error){failed(error);return;}const chunks:Buffer[]=[];
    stream!.on('error',failed);stream!.on('data',(bytes:Buffer)=>chunks.push(bytes));stream!.on('end',()=>{file.close();ok(Buffer.concat(chunks).toString('utf8'));});});
  });file.readEntry();
 });
}
function replace(source:string,before:string,after:string,count=1){
 if(source.split(before).length!==count+1)fail('binding','Pinned native merge source seam changed.');
 return source.replaceAll(before,after);
}
/** A merger's text windows: what it could not apply is an error, what it renamed is status text; InsightWcMerge reads both. */
function report(source:string,method:string,buffer:string,failed:boolean){
 return replace(source,'void '+method+'{\n','void '+method+'{\n\t\tif (java.awt.GraphicsEnvironment.isHeadless() && '+buffer+'.length() > 0) {\n\t\t\tString text = '+buffer+'.toString();\n\t\t\t'+buffer+' = new StringBuffer();\n\t\t\t'+
  (failed?'ghidra.util.Msg.error(this, text)':'mergeManager.setStatusText(text)')+';\n\t\t}\n');
}
export async function nativeMergeSources(home:string){
 const result=[];
 for(const [module,name]of pins){
  const archive=join(home,'Ghidra',module,'lib',module.split('/')[1]+'-src.zip');
  let source=await entry(archive,name);
  if(name.endsWith('/ListingMergeManager.java')){
   source=replace(source,'mergePanel.setTopComponent(conflictInfoPanel);','if (mergePanel != null) mergePanel.setTopComponent(conflictInfoPanel);');
   // Only the function merger shows the messages of the shared merge; the other mergers leave theirs unread.
   source=replace(source,'\t\t\t\tcurrentMerger = null;\n\t\t\t\tcommit = true;',`\t\t\t\tif (mergeMy.hasErrorMessage()) Msg.error(this, mergeMy.getErrorMessage());
				if (mergeMy.hasInfoMessage()) mergeManager.setStatusText(mergeMy.getInfoMessage());
				currentMerger = null;
				commit = true;`);
   source=replace(source,'\tpublic FunctionTagListingMerger getFunctionTagListingMerger() {',`\t/** What the current merger would ask a person about. */
	public String getConflictType() {
		return currentMerger == null ? "Listing" : currentMerger.getConflictType();
	}

	/** The panel with the choices it would offer, or null. */
	public javax.swing.JComponent getConflictPanel() {
		if (currentMerger instanceof AbstractListingMerger merger) return (javax.swing.JComponent) merger.currentConflictPanel;
		if (currentMerger instanceof AbstractFunctionMerger merger) return (javax.swing.JComponent) merger.currentConflictPanel;
		return null;
	}

	public FunctionTagListingMerger getFunctionTagListingMerger() {`);
   for(const method of ['setListingViewsToEntireProgram','emptyListingViewForPrograms'])source=replace(source,'private void '+method+'() {','private void '+method+'() {\n\t\tif (mergePanel == null) return;');
  }else if(name.endsWith('/GhidraFileData.java')){
   source=replace(source,'if (SystemUtilities.isInHeadlessMode()) {','if (false /* Insight native headless merge adapter installed */) {',2);
   // The quick check-in sends the copy's changed buffers onto the server's latest version, so it is only right while the
   // copy's base is that version. The cached item can lag a check-in another client just completed (#172): its buffers
   // then land on a newer version, dropping that version's edits and corrupting its tables. Read the version under the
   // check-in lock instead; a newer one takes Ghidra's merge path.
   source=replace(source,'private boolean quickCheckin(CheckinHandler checkinHandler, TaskMonitor monitor)',
    '/** The version a quick check-in creates: one past the version read under the check-in lock. */\n\tprivate int quickCheckinVersion;\n\n\tprivate boolean quickCheckin(CheckinHandler checkinHandler, TaskMonitor monitor)');
   source=replace(source,'if (versionedFolderItem.getCurrentVersion() != folderItem.getCheckoutVersion()) {',
    'FolderItem lockedLatest = versionedFileSystem.getItem(parent.getPathname(), name);\n\t\t\t\tquickCheckinVersion = lockedLatest == null ? -1 : lockedLatest.getCurrentVersion() + 1;\n\t\t\t\tif (lockedLatest == null || lockedLatest.getCurrentVersion() != folderItem.getCheckoutVersion()) {');
   // After the quick check-in releases the lock, Ghidra names the copy after the server's latest version without
   // downloading it; another client's version published in between would label this copy's content as that one, and its
   // next check-in would pass the base check. The copy holds exactly the version it created.
   source=replace(source,'folderItem.updateCheckout(versionedFolderItem, !quickCheckin, monitor);',
    'folderItem.updateCheckout(versionedFolderItem, !quickCheckin, monitor);\n\t\t\t\t\t\tif (quickCheckin) folderItem.setCheckout(folderItem.getCheckoutId(), folderItem.isCheckedOutExclusive(), quickCheckinVersion, folderItem.getCurrentVersion());');
   source=replace(source,'DomainObject latestObj = null; // TODO: Is there some way to leverage the buffer file we already copied into tmpItem? Missing required change set',
    'boolean mergeChanged = true;\n\t\t\t\tDomainObject latestObj = null; // TODO: Is there some way to leverage the buffer file we already copied into tmpItem? Missing required change set');
   source=replace(source,'mergeObj.save("Merge with version " + mergeVer, monitor);',
    `// A native merge can leave the latest-version result unchanged, even when
					// the source checkout has local saves (e.g. Ghidra's open-time rewrite).
					// save() otherwise skips it, leaving no cumulative change files for
					// updateCheckoutFrom. Let the native save create those files, without
					// adding an edit or synthesizing a change set.
					mergeChanged = ((DomainObjectAdapterDB) mergeObj).getDBHandle().isChanged();
					((DomainObjectAdapterDB) mergeObj).setChanged(true);
					mergeObj.save("Merge with version " + mergeVer, monitor);`);
   source=replace(source,'tmpItem = null; // update removes temporary file if successful',
    `tmpItem = null; // update removes temporary file if successful
				if (!mergeChanged) {
					// The native result had no buffer changes relative to mergeVer.
					// Record its new local version as clean, keeping the same checkout
					// and the exact version merged, even if the server advances again.
					folderItem.setCheckout(checkoutId, folderItem.isCheckedOutExclusive(), mergeVer,
						folderItem.getCurrentVersion());
				}`);
  }
  else if(name.endsWith('/ProgramContextMergeManager.java'))source=replace(source,'mergePanel.setTopComponent(conflictInfoPanel);','if (mergePanel != null) mergePanel.setTopComponent(conflictInfoPanel);');
  else if(name.endsWith('/RegisterMergeManager.java')){
   source=replace(source,'\t\tlistingMergePanel.setTopComponent(conflictInfoPanel);','\t\tif (listingMergePanel != null) listingMergePanel.setTopComponent(conflictInfoPanel);');
   source=replace(source,'\t\t\t\t\tlistingMergePanel.setBottomComponent(panel);','\t\t\t\t\tif (listingMergePanel != null) listingMergePanel.setBottomComponent(panel);');
   source=replace(source,'\t\t\t\t\tlistingMergePanel.clearAllBackgrounds();','\t\t\t\t\tif (listingMergePanel == null) return;\n\t\t\t\t\tlistingMergePanel.clearAllBackgrounds();');
   source=replace(source,'\t\t\tmergeManager.showListingMergePanel(minAddress);','\t\t\tif (listingMergePanel == null) mergeManager.showComponent(conflictPanel, "Register", null);\n\t\t\tmergeManager.showListingMergePanel(minAddress);');
  }
  else if(name.endsWith('/AbstractListingMerger.java')){
   source=report(source,'showResolveErrors() ','errorBuf',true);
   source=report(source,'showResolveInfo() ','infoBuf',false);
  }
  // Its only messages are library paths Ghidra could not set.
  else if(name.endsWith('/ExternalProgramMerger.java'))source=report(source,'showResolveInfo() ','infoBuf',true);
  // These mergers log a conflict they cannot display and go on, which keeps the latest version and drops the copy's edit
  // (#225). Without a listing panel they reach showListingMergePanel, which refuses the merge.
  else if(name.endsWith('/FunctionMerger.java')){
   source=replace(source,'SwingUtilities.invokeAndWait(() -> listingPanel.setBottomComponent(conflictPanel));','if (listingPanel != null) SwingUtilities.invokeAndWait(() -> listingPanel.setBottomComponent(conflictPanel));');
   source=replace(source,'SwingUtilities.invokeLater(() -> {\n\t\t\t\t// Set background color','if (listingPanel != null) SwingUtilities.invokeLater(() -> {\n\t\t\t\t// Set background color');
  }
  else if(name.endsWith('/SymbolMerger.java')){
   for(const panel of ['conflictPanel','emptyConflictPanel'])source=replace(source,'\t\t\t\t\t\tlistingPanel.setBottomComponent('+panel+');','\t\t\t\t\t\tif (listingPanel != null) listingPanel.setBottomComponent('+panel+');');
   source=replace(source,'\t\t\t\t\tlistingPanel.clearAllBackgrounds();','\t\t\t\t\tif (listingPanel == null) return;\n\t\t\t\t\tlistingPanel.clearAllBackgrounds();');
  }
  else if(name.endsWith('/FunctionTagListingMerger.java')){
   source=replace(source,'\t\t\t\t\tlistingPanel.setBottomComponent(conflictPanel);','\t\t\t\t\tif (listingPanel != null) listingPanel.setBottomComponent(conflictPanel);');
   source=replace(source,'\t\t\t\t\tlistingPanel.clearAllBackgrounds();','\t\t\t\t\tif (listingPanel == null) return;\n\t\t\t\t\tlistingPanel.clearAllBackgrounds();');
  }
  else if(name.endsWith('/ExternalFunctionMerger.java')){
   for(const panel of ['conflictInfoPanel','listingConflictInfoPanel'])source=replace(source,'listingMergePanel.setTopComponent('+panel+');','if (listingMergePanel != null) listingMergePanel.setTopComponent('+panel+');');
   source=replace(source,'Swing.runNow(() -> listingPanel.setBottomComponent(conflictPanel));','if (listingPanel != null) Swing.runNow(() -> listingPanel.setBottomComponent(conflictPanel));');
   // Its own panel shows two listings, which needs a display.
   source=replace(source,'\t\t\tif (addConflictPanel == null) {','\t\t\tif (listingMergePanel == null) mergeManager.showComponent(new javax.swing.JLabel(mySymbol.getName(true) + " was added by both"), "External", null);\n\t\t\tif (addConflictPanel == null) {');
  }
  else if(name.endsWith('/AbstractFunctionMerger.java')){
   source=replace(source,'SwingUtilities.invokeAndWait(() -> listingPanel.setBottomComponent(conflictPanel));\n\t\t\tSwingUtilities.invokeLater(() -> {','if (listingPanel != null) SwingUtilities.invokeAndWait(() -> listingPanel.setBottomComponent(conflictPanel));\n\t\t\tif (listingPanel != null) SwingUtilities.invokeLater(() -> {');
   source=report(source,'showResolveErrors(final String title) ','errorBuf',true);
   source=report(source,'showResolveInfo(final String title) ','infoBuf',false);
  }
  else {
   source=replace(source,'if (myComment != null && !myComment.equals(origBlocks[index].getComment()) ||\n\t\t\t\t(myComment == null)) {','if (!java.util.Objects.equals(myComment, origBlocks[index].getComment())) {');
   const start=source.indexOf('\tprivate boolean isCommentConflict(int index) {');if(start<0)fail('binding','Pinned native memory conflict source changed.');
   let depth=0,end=0;for(let n=source.indexOf('{',start);n<source.length;n++){if(source[n]==='{')depth++;if(source[n]==='}'&&--depth===0){end=n+1;break;}}
   if(!end)fail('binding','Pinned native memory conflict source changed.');
   source=source.slice(0,start)+`\tprivate boolean isCommentConflict(int index) {
        String original = origBlocks[index].getComment();
        String latest = latestBlocks[index].getComment();
        String mine = myBlocks[index].getComment();
        return !java.util.Objects.equals(mine, original) &&
            !java.util.Objects.equals(latest, original) && !java.util.Objects.equals(mine, latest);
    }`+source.slice(end);
  }
  result.push({name,source});
 }
 return result;
}

/** Identity of these patches (this module's own code): compiled helpers are reused while it and the Ghidra version stay. */
export async function nativeMergePatchesKey():Promise<string>{
 return createHash('sha256').update(await readFile(fileURLToPath(import.meta.url))).digest('hex');
}

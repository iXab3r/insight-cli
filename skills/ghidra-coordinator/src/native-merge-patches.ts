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
 ['Framework/FileSystem','ghidra/framework/store/local/LocalDatabaseItem.java'],
 ['Framework/DB','db/MasterTable.java'],
 ['Framework/SoftwareModeling','ghidra/program/database/bookmark/BookmarkDBManager.java'],
 ['Framework/SoftwareModeling','ghidra/program/database/bookmark/BookmarkDBAdapterV3.java'],
 ['Features/Base','ghidra/app/merge/listing/ProgramContextMergeManager.java'],
 ['Features/Base','ghidra/app/merge/listing/RegisterMergeManager.java'],
 ['Features/Base','ghidra/app/merge/listing/AbstractListingMerger.java'],
 ['Features/Base','ghidra/app/merge/listing/ExternalFunctionMerger.java'],
 ['Features/Base','ghidra/app/merge/listing/ExternalProgramMerger.java'],
 ['Features/Base','ghidra/app/merge/listing/AbstractFunctionMerger.java'],
 ['Features/Base','ghidra/app/merge/listing/FunctionMerger.java'],
 ['Features/Base','ghidra/app/merge/listing/FunctionVariableStorageConflicts.java'],
 ['Features/Base','ghidra/app/merge/listing/SymbolMerger.java'],
 ['Features/Base','ghidra/app/merge/listing/CodeUnitMerger.java'],
 ['Framework/SoftwareModeling','ghidra/program/database/ProgramDBChangeSet.java'],
 ['Features/Base','ghidra/app/merge/listing/FunctionTagListingMerger.java'],
 ['Features/Base','ghidra/app/merge/listing/BookmarkMerger.java'],
 ['Features/Base','ghidra/app/merge/listing/ReferenceMerger.java'],
 ['Features/Base','ghidra/program/util/ProgramMerge.java'],
 ['Features/Base','ghidra/app/merge/propertylist/PropertyListMergeManager.java'],
 ['Features/Base','ghidra/app/merge/datatypes/DataTypeMergeManager.java'],
 ['Framework/SoftwareModeling','ghidra/program/database/data/DataTypeManagerDB.java'],
 ['Features/Base','ghidra/app/merge/tree/ProgramTreeMergeManager.java'],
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
/** The table of variables for this conflict needs a display. */
const storageConflict=(place:string)=>`\t\tif (java.awt.GraphicsEnvironment.isHeadless()) {
			StringBuilder both = new StringBuilder("The storage of variables of the function at " + `+place+` + " differs. Latest:");
			for (Variable v : pair.first) both.append(' ').append(v);
			both.append(". Checked Out:");
			for (Variable v : pair.second) both.append(' ').append(v);
			mergeManager.showComponent(new javax.swing.JLabel(both.toString()), "Function", null);
		}
`;
export async function nativeMergeSources(home:string){
 const result=[];
 for(const [module,name]of pins){
  const archive=join(home,'Ghidra',module,'lib',module.split('/')[1]+'-src.zip');
  let source=await entry(archive,name);
  if(name.endsWith('/ListingMergeManager.java')){
   source=replace(source,'mergePanel.setTopComponent(conflictInfoPanel);','if (mergePanel != null) mergePanel.setTopComponent(conflictInfoPanel);');
   // Differences are found for whole code units, but the two change sets were compared by address: a change inside an
   // instruction by the copy did not meet the latest version's change at its start, and replaced it.
   // The latest version's change set does not list the functions and data whose type was replaced or deleted: a rename by
   // the copy brought the old type back.
   source=replace(source,'latestSet.intersect(mySet);','withGoneTypes(latestSet.intersect(wholeCodeUnits(mySet)));');
   // The types are merged by now. Applying a signature or data of the copy would replace the merged type of the same id by the
   // copy's, undoing what the latest version changed in it.
   source=replace(source,'\t\t\tmergeMy = new ProgramMerge(programs[RESULT], programs[MY]);\n','\t\t\tmergeMy = new ProgramMerge(programs[RESULT], programs[MY]);\n\t\t\tmergeMy.base = programs[ORIGINAL];\n');
   source=replace(source,'\tpublic void initMergeInfo() {\n','\tpublic void initMergeInfo() {\n\t\t((ghidra.program.database.data.DataTypeManagerDB) programs[RESULT].getDataTypeManager()).keepOwnTypes = true;\n');
   // Only the function merger shows the messages of the shared merge; the other mergers leave theirs unread.
   source=replace(source,'\t\t\t\tcurrentMerger = null;\n\t\t\t\tcommit = true;',`\t\t\t\tif (mergeMy.hasErrorMessage()) Msg.error(this, mergeMy.getErrorMessage());
				if (mergeMy.hasInfoMessage()) mergeManager.setStatusText(mergeMy.getInfoMessage());
				currentMerger = null;
				commit = true;`);
   // Ghidra carries only the path of a renamed library, and finds external functions by the name of theirs.
   source=replace(source,'\t\t\t\tinitializeMergers();\n','\t\t\t\trenameLibraries();\n\t\t\t\tinitializeMergers();\n');
   source=replace(source,'\t/* (non-Javadoc)\n\t * @see ghidra.app.merge.MergeResolver#getName()\n',`\t/** With the functions and data the copy changed whose type the latest version replaced or deleted. */
	private AddressSetView withGoneTypes(AddressSetView both) {
		AddressSet found = new AddressSet(both);
		Program was = programs[ORIGINAL];
		ghidra.program.model.data.DataTypeManager old = was.getDataTypeManager(), now = programs[LATEST].getDataTypeManager();
		java.util.function.Predicate<ghidra.program.model.data.DataType> gone = type -> {
			while (true) {
				if (type instanceof ghidra.program.model.data.Pointer pointer) {
					if (pointer.getDataType() == null) return false;
					type = pointer.getDataType();
				}
				else if (type instanceof ghidra.program.model.data.Array array) type = array.getDataType();
				else return !(type instanceof ghidra.program.model.data.BuiltInDataType) && now.getDataType(old.getID(type)) == null;
			}
		};
		AddressSetView where = wholeCodeUnits(mySet);
		for (ghidra.program.model.listing.Function function : was.getFunctionManager().getFunctions(where, true)) {
			boolean used = gone.test(function.getReturnType());
			for (ghidra.program.model.listing.Variable variable : function.getAllVariables()) used |= gone.test(variable.getDataType());
			if (used) found.add(function.getEntryPoint());
		}
		for (ghidra.program.model.listing.Data data : was.getListing().getDefinedData(where, true))
			if (gone.test(data.getDataType())) found.add(data.getMinAddress(), data.getMaxAddress());
		return found.intersect(programs[RESULT].getMemory());
	}

	AddressSetView wholeCodeUnits(AddressSetView changes) {
		AddressSet whole = new AddressSet(changes);
		for (AddressRange range : changes)
			for (int side : new int[] { MY, LATEST })
				for (Address end : new Address[] { range.getMinAddress(), range.getMaxAddress() }) {
					ghidra.program.model.listing.CodeUnit unit = programs[side].getListing().getCodeUnitContaining(end);
					if (unit != null) whole.add(unit.getMinAddress(), unit.getMaxAddress());
				}
		return SimpleDiffUtility.expandAddressSetToIncludeFullDelaySlots(programs[MY], whole);
	}

	/** Takes over the names of libraries that only the copy renamed. */
	private void renameLibraries() {
		for (String name : programs[ORIGINAL].getExternalManager().getExternalLibraryNames()) {
			long id = programs[ORIGINAL].getSymbolTable().getLibrarySymbol(name).getID();
			ghidra.program.model.symbol.Symbol mine = programs[MY].getSymbolTable().getSymbol(id), merged = programs[RESULT].getSymbolTable().getSymbol(id);
			if (mine == null || merged == null || mine.getName().equals(name) || !merged.getName().equals(name)) continue;
			try {
				programs[RESULT].getExternalManager().updateExternalLibraryName(name, mine.getName(), mine.getSource());
			}
			catch (UsrException e) {
				Msg.error(this, "Couldn't rename library " + name + " to " + mine.getName() + ": " + e.getMessage());
			}
		}
	}

	/* (non-Javadoc)
	 * @see ghidra.app.merge.MergeResolver#getName()
`);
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
   // next check-in would pass the base check. The copy holds exactly the version it created, and is named so at once.
   source=replace(source,'folderItem.updateCheckout(versionedFolderItem, !quickCheckin, monitor);',
    'if (quickCheckin) ((ghidra.framework.store.local.LocalDatabaseItem) folderItem).updateCheckout(quickCheckinVersion);\n\t\t\t\t\t\telse folderItem.updateCheckout(versionedFolderItem, true, monitor);');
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
  else if(name.endsWith('/LocalDatabaseItem.java'))source=replace(source,'\t@Override\n\tpublic void updateCheckout(FolderItem item, int checkoutVersion) throws IOException {',`\t/** Records that this checked-out copy holds the content of version \`checkoutVersion\`. */
	public void updateCheckout(int checkoutVersion) throws IOException {
		synchronized (fileSystem) {
			long checkoutId = getCheckoutId();
			boolean exclusive = isCheckedOutExclusive();
			privateDb.updateCheckoutCopy();
			setCheckout(checkoutId, exclusive, checkoutVersion, getCurrentVersion());
		}
	}

	@Override
	public void updateCheckout(FolderItem item, int checkoutVersion) throws IOException {`);
  // An open program that Ghidra moved onto a newer version went on counting tables and bookmark types from its old one: a
  // table or type made next took the number of one the other version had added, and the published database lost that.
  // Headless workers open the program again; this is for a GUI.
  else if(name.endsWith('/MasterTable.java'))source=replace(source,'\t\ttableRecords = trList.toArray(new TableRecord[trList.size()]);\n\t\treturn tableRecords;','\t\ttableRecords = trList.toArray(new TableRecord[trList.size()]);\n\t\tif (tableRecords.length > 0) nextTableNum = Math.max(nextTableNum, tableRecords[tableRecords.length - 1].getTableNum() + 1);\n\t\treturn tableRecords;');
  else if(name.endsWith('/BookmarkDBManager.java'))source=replace(source,'\tprivate void refreshBookmarkTypes() {\n',`\tprivate void refreshBookmarkTypes() {
		try {
			for (DBRecord record : bookmarkTypeAdapter.getRecords()) {
				int typeId = (int) record.getKey();
				String name = record.getString(BookmarkTypeDBAdapter.TYPE_NAME_COL);
				BookmarkTypeDB known = (BookmarkTypeDB) typesArray.get(typeId);
				if (known != null && known.getTypeString().equals(name)) continue;
				BookmarkTypeDB type = new BookmarkTypeDB(typeId, name);
				typesByName.put(name, type);
				typesArray.put(typeId, type);
			}
		}
		catch (IOException e) {
			dbError(e);
		}
`);
  else if(name.endsWith('/BookmarkDBAdapterV3.java'))source=replace(source,'\tvoid reloadTables() {\n',`\tvoid reloadTables() {
		int count = tables.length;
		for (Table table : dbHandle.getTables())
			if (table.getName().matches(BOOKMARK_TABLE_NAME + "\\\\d+"))
				count = Math.max(count, Integer.parseInt(table.getName().substring(BOOKMARK_TABLE_NAME.length())) + 1);
		tables = java.util.Arrays.copyOf(tables, count);
`);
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
  else if(name.endsWith('/ExternalProgramMerger.java')){
   // Its only messages are library paths Ghidra could not set.
   source=report(source,'showResolveInfo() ','infoBuf',true);
   // A library without functions has no symbol mapping. Ghidra then takes its symbol id in the copy for the result's, where
   // that id can belong to a symbol the latest version added: the library got lost or took that symbol's name.
   source=replace(source,'\t\t\t\tresultID = myID;','\t\t\t\tresultID = getResultIDForMyLibrary(myName, myID);',2);
   source=replace(source,'if ((resultID != -1) && (resultID != myID)) {','if (resultID != -1) {');
   source=replace(source,'\tprivate long getOriginalIDForResultID(long resultID) {',`\t/** The result's library of this name, or else an id no result symbol has: the library is then created. */
	private long getResultIDForMyLibrary(String name, long myID) {
		SymbolTable symbols = resultPgm.getSymbolTable();
		Symbol library = symbols.getLibrarySymbol(name);
		return library != null ? library.getID() : Long.MAX_VALUE - myID;
	}

	private long getOriginalIDForResultID(long resultID) {`);
  }
  // A merged tree is made again and gets a new id, so to later copies the one they changed looks deleted. Creating it
  // under its old name failed.
  else if(name.endsWith('/ProgramTreeMergeManager.java')){
   source=replace(source,'\t\t\t\t\tcreateTree(resultListing, myTreeName, myRoot);',`\t\t\t\t\tString treeName = getUniqueTreeName(myTreeName);
					createTree(resultListing, treeName, myRoot);
					if (!treeName.equals(myTreeName)) mergeManager.setStatusText("Both versions changed the program tree " + myTreeName +
						": the copy's tree is added as " + treeName);`);
   // Adding first a tree made again under the name of one still to be removed gave it another name.
   const added='\t\t\tapplyAdditions(myAddedList);',changed='\t\t\tapplyChanges(changeList);';
   source=replace(replace(replace(source,added,'@@'),changed,added),'@@',changed);
  }
  else if(name.endsWith('/DataTypeManagerDB.java')){
   source=replace(source,'abstract public class DataTypeManagerDB implements DataTypeManager {','abstract public class DataTypeManagerDB implements DataTypeManager {\n\n\t/** Set while the listing merges: a type already here, also one from an archive, keeps its content when it is applied again. */\n\tpublic boolean keepOwnTypes;');
   // A type the latest version replaced by another of the same name is that one now, wherever the copy still uses the old one.
   source=replace(source,'\t\tif (sourceArchive.getSourceArchiveID().equals(getUniversalID())) {\n\t\t\t// Avoid conflict handling','\t\tDataType replaced = keepOwnTypes ? getDataType(dataType.getDataTypePath()) : null;\n\t\tif (replaced != null) return replaced;\n\n\t\tif (sourceArchive.getSourceArchiveID().equals(getUniversalID())) {\n\t\t\t// Avoid conflict handling');
   source=replace(source,'\t\t\tif (!DataTypeDB.isEquivalent(existingDataType, dataType, currentHandler) &&','\t\t\tif (!keepOwnTypes &&\n\t\t\t\t!DataTypeDB.isEquivalent(existingDataType, dataType, currentHandler) &&');
  }
  else if(name.endsWith('/FunctionVariableStorageConflicts.java')){
   source=replace(source,'\tFunctionVariableStorageConflicts(Function function1, Function function2,\n',`\tprivate static java.util.List<Variable> changed(Function function, Function original) {
		java.util.List<Variable> all = new java.util.ArrayList<>(Arrays.asList(function.getAllVariables()));
		if (original != null) for (Variable was : original.getLocalVariables())
			all.removeIf(now -> !(now instanceof ghidra.program.model.listing.Parameter) && now.getFirstUseOffset() == was.getFirstUseOffset() &&
				now.getVariableStorage().getSerializationString().equals(was.getVariableStorage().getSerializationString()) &&
				now.getName().equals(was.getName()) && java.util.Objects.equals(now.getComment(), was.getComment()) &&
				now.getDataType().getPathName().equals(was.getDataType().getPathName()));
		return all;
	}

	FunctionVariableStorageConflicts(Function function1, Function function2, Function original,
`);
   source=replace(source,'super(Arrays.asList(function1.getAllVariables()),\n\t\t\tArrays.asList(function2.getAllVariables()),','super(changed(function1, original), changed(function2, original),');
  }
  // It looks only at the start of a code unit both sides changed, not at references from inside one.
  else if(name.endsWith('/ReferenceMerger.java')){
   source=replace(source,'\t\tdetermineChanges(possibleConflicts, monitor);\n','\t\tdetermineChanges(possibleConflicts, monitor);\n\t\tmergeInside(possibleConflicts, monitor);\n');
   source=replace(source,'\t@Override\n\tpublic void autoMerge(int progressMin, int progressMax, TaskMonitor monitor)',`\tprivate static String references(ghidra.program.model.listing.Program program, Address from) {
		java.util.TreeSet<String> all = new java.util.TreeSet<>();
		for (Reference at : program.getReferenceManager().getReferencesFrom(from))
			all.add(at.getOperandIndex() + " " + at + " " + at.getReferenceType() + " " + at.isPrimary());
		return all.toString();
	}

	private void mergeInside(AddressSetView units, TaskMonitor monitor) throws CancelledException {
		AddressSet inside = new AddressSet();
		for (ghidra.program.model.listing.Program program : new ghidra.program.model.listing.Program[] { originalPgm, myPgm })
			for (Address from : program.getReferenceManager().getReferenceSourceIterator(units, true))
				if (resultPgm.getListing().getCodeUnitAt(from) == null) inside.add(from);
		for (Address from : inside.getAddresses(true)) {
			String was = references(originalPgm, from), mine = references(myPgm, from), latest = references(latestPgm, from);
			if (mine.equals(was) || mine.equals(latest)) continue;
			if (latest.equals(was)) replaceReferences(new AddressSet(from), KEEP_MY, monitor);
			else Msg.error(this, "Both versions changed the references from " + from + ": " + latest + " and " + mine);
		}
	}

	@Override
	public void autoMerge(int progressMin, int progressMax, TaskMonitor monitor)`);
  }
  // Ghidra allows one Note per address, but its program and our set-bookmark hold one per category: a second one was lost
  // or stopped the merge. Notes merge by category like every other bookmark type.
  else if(name.endsWith('/BookmarkMerger.java')){
   source=replace(source,'if (currentBookmark.getTypeString() == BookmarkType.NOTE) {','if (false) {');
   source=replace(source,'if (currentBookmark.getTypeString().equals(BookmarkType.NOTE)) {','if (false) {');
   source=replace(source,'\t\tif (bookmarkType.equals(BookmarkType.NOTE)) {','\t\tif (false) {');
  }
  else if(name.endsWith('/ProgramMerge.java')){source=replace(source,'\t\t\tif (type.equals(BookmarkType.NOTE)) {','\t\t\tif (type.equals(BookmarkType.NOTE) && category == null) {');
   source=replace(source,'\t\t\tif (originRef.isExternalReference()) {\n\t\t\t\tupdateExternalLocation(','\t\t\tif (originRef.isExternalReference()) {\n\t\t\t\tSymbol known = known(((ExternalReference) originRef).getExternalLocation().getSymbol());\n\t\t\t\tif (known != null) return referTo(rm, originRef, known);\n\t\t\t\tupdateExternalLocation(');
   // A thunk of a thunk was refused when its target, made by the same copy, has a higher address.
   source=replace(source,'\t\tAddressIterator thunkIter = originThunkSet.getAddresses(true);\n','\t\tjava.util.List<Address> ordered = new java.util.ArrayList<>();\n\t\tfor (Address thunk : originThunkSet.getAddresses(true)) ordered.add(thunk);\n\t\tordered.sort(java.util.Comparator.comparingInt(this::depth));\n\t\tjava.util.Iterator<Address> thunkIter = ordered.iterator();\n');
   source=replace(source,'\tprivate boolean isThunkFunction(Address originEntryPoint) {\n','\tprivate int depth(Address thunk) {\n\t\tint depth = 0;\n\t\tfor (Function at = originListing.getFunctionAt(thunk); at != null; at = at.getThunkedFunction(false)) depth++;\n\t\treturn depth;\n\t}\n\n\tprivate boolean isThunkFunction(Address originEntryPoint) {\n');
   source=replace(source,'\tprivate void updateExternalLocation(',`\t/** The common version of both sides. */
\tpublic Program base;

\t/**
	 * An external location both sides had already: under the name it has by now. A label that became a function has another
	 * id and the same external address.
	 */
	private Symbol known(Symbol origin) {
		if (base == null || origin == null) return null;
		Symbol was = base.getSymbolTable().getSymbol(origin.getID());
		if (was == null || !was.isExternal()) {
			was = base.getSymbolTable().getPrimarySymbol(origin.getAddress());
			if (was == null || SimpleDiffUtility.getMatchingExternalSymbol(origin.getProgram(), origin, base, false, java.util.Set.of(was.getID())) == null) return null;
		}
		Symbol now = resultProgram.getSymbolTable().getSymbol(was.getID());
		if (now == null) {
			now = resultProgram.getSymbolTable().getPrimarySymbol(was.getAddress());
			if (now != null && now.getSymbolType() == was.getSymbolType()) return null;
		}
		return now != null && now.isExternal() ? now : null;
	}

	private Reference referTo(ReferenceManager rm, Reference originRef, Symbol to) {
		try {
			return rm.addExternalReference(originRef.getFromAddress(), originRef.getOperandIndex(), resultProgram.getExternalManager().getExternalLocation(to), originRef.getSource(), originRef.getReferenceType());
		}
		catch (InvalidInputException e) {
			throw new ghidra.util.exception.AssertException(e);
		}
	}

	private void updateExternalLocation(`);
   source=replace(source,'\t\t\tFunction originThunkedFunctionInResult =\n\t\t\t\tDiffUtility.getFunction(originThunkedFunction, resultProgram);','\t\t\tSymbol knownTarget = originThunkedFunction.isExternal() ? known(originThunkedFunction.getSymbol()) : null;\n\t\t\tFunction originThunkedFunctionInResult = knownTarget != null && knownTarget.getObject() instanceof Function known ? known :\n\t\t\t\tDiffUtility.getFunction(originThunkedFunction, resultProgram);');
  }
  else if(name.endsWith('/PropertyListMergeManager.java')){
   // A group whose last option the copy removed is no longer in the copy, and Ghidra looked only at the copy's groups.
   source=replace(source,'\t\tint myNamesCount = myNames.size();',`\t\tmyNames = new ArrayList<>(myNames);
		for (String name : origNames)
			if (latestNames.contains(name) && !myNames.contains(name)) myNames.add(name);
		int myNamesCount = myNames.size();`);
   // Likewise a group whose last option the latest version removed and the copy changed.
   source=replace(source,'\t\t\t\telse if (isInLatest) {','\t\t\t\telse {');
   source=replace(source,'\t\tif (!Objects.equals(myValue, origValue)) {\n\t\t\tsetValue(resultList, propertyName, myList.getType(propertyName), myValue);\n\t\t}',`\t\tif (origValue != null && !Objects.equals(myValue, origValue)) {
			// removed by the latest version, changed by mine
			String listName = resultList.getName();
			getConflictList(listName).add(new ConflictInfo(listName, propertyName, OptionType.NO_TYPE,
				myList.getType(propertyName), origList.getType(propertyName), null, myValue, origValue));
			++totalConflictCount;
		}
		else if (!Objects.equals(myValue, origValue)) {
			setValue(resultList, propertyName, myList.getType(propertyName), myValue);
		}`);
   source=replace(source,'\tprivate void setValue(Options options, String propertyName, OptionType type, Object value) {\n','\tprivate void setValue(Options options, String propertyName, OptionType type, Object value) {\n\t\tif (options.contains(propertyName) && options.getType(propertyName) != type) options.removeOption(propertyName);\n');
   // Any two copies that ran an analysis differ in the times it took; nobody can or needs to decide that.
   source=replace(source,'\t\t\t// my change conflicts with latest change\n','\t\t\tif (origValue == null ? myList.getObject(propertyName, null) instanceof ghidra.app.plugin.core.analysis.StoredAnalyzerTimes : origList.getObject(propertyName, null) instanceof ghidra.app.plugin.core.analysis.StoredAnalyzerTimes) return;\n\t\t\t// my change conflicts with latest change\n');
   // Options of the other types (float, enum, custom...) had no value here, so a change of one was not seen.
   source=replace(source,'\t\t\tdefault:\n\t\t\t\treturn null;','\t\t\tdefault:\n\t\t\t\treturn type.convertObjectToString(options.getObject(propertyName, null));');
   source=replace(source,'\t\t\tcase NO_TYPE:\n\t\t\tdefault:\n','\t\t\tcase NO_TYPE:\n\t\t\t\tbreak;\n\t\t\tdefault:\n\t\t\t\toptions.putObject(propertyName, type.convertStringToObject((String) value));\n');
  }
  else if(name.endsWith('/DataTypeMergeManager.java')){
   // A new type of the name the copy took from another one became its `.conflict`, and so did types that exchanged names.
   source=replace(source,'\t\t\tprocessDataTypesAdded();\n','\t\t\trenameWhereFree();\n\t\t\tprocessDataTypesAdded();\n');
   source=replace(source,'\t\t\tprocessDataTypeChanges();\n','\t\t\tprocessDataTypeChanges();\n\t\t\trenameWhereFree();\n');
   source=replace(source,'\tprivate void processDataTypesAdded() throws CancelledException {\n',`\t/** Gives the types the copy renamed or moved their new path where nothing else has it. */
	private void renameWhereFree() {
		for (Long id : myDtChangeList) {
			DataType mine = dtms[MY].getDataType(id), result = dtms[RESULT].getDataType(id);
			if (mine == null || result == null || mine instanceof Pointer || mine instanceof Array || dtms[RESULT].getDataType(mine.getDataTypePath()) != null) continue;
			processDataTypeMoved(id);
			processDataTypeRenamed(id);
		}
	}

	private void processDataTypesAdded() throws CancelledException {
`);
   // Ghidra compared neither descriptions nor settings, and left them, calling conventions and comments out of an update.
   source=replace(source,'\t\t\tif (dt1.getClass() == dt2.getClass()) {\n\t\t\t\tif (dt1 instanceof Composite) {',`\t\t\tif (dt1.getClass() == dt2.getClass()) {
				if ((dt1 instanceof Composite || dt1 instanceof Enum) &&
					!StringUtils.defaultString(dt1.getDescription()).equals(StringUtils.defaultString(dt2.getDescription()))) return true;
				if (dt1 instanceof TypeDef && !sameSettings(dt1.getDefaultSettings(), dt2.getDefaultSettings())) return true;
				if (dt1 instanceof FunctionDefinition f1 && dt2 instanceof FunctionDefinition f2 &&
					(!StringUtils.defaultString(f1.getComment()).equals(StringUtils.defaultString(f2.getComment())) ||
						!sameArguments(f1.getArguments(), f2.getArguments()))) return true;
				if (dt1 instanceof Composite) {`);
   source=replace(source,'\t\t\t!Objects.equals(dtc1.getComment(), dtc2.getComment())) {','\t\t\t!Objects.equals(dtc1.getComment(), dtc2.getComment()) ||\n\t\t\t!sameSettings(dtc1.getDefaultSettings(), dtc2.getDefaultSettings())) {');
   // A type the copy replaced by another of the same name is a new type there, and the old one just left out of the change set:
   // the old one stayed, with everything that uses it, and the new one was added as .conflict.
   source=replace(source,'dtms[RESULT].addDataType(newDt, DataTypeConflictHandler.DEFAULT_HANDLER);','addOrReplace(dataTypeID, newDt, resolvedDataTypes);',2);
   source=replace(source,'\t\t\t\t\tdtms[RESULT].addDataType(myDt, DataTypeConflictHandler.DEFAULT_HANDLER);','\t\t\t\t\taddOrReplace(myDtKey, myDt, myResolvedDts);');
   source=replace(source,'\t\t\tif (equivalentDataTypeFound(myDtKey, myDt)) {\n','\t\t\tif (equivalentDataTypeFound(myDtKey, myDt)) {\n\t\t\t\tif (myResolvedDts.get(myDtKey) != null) completeNewType(myDt, myResolvedDts.get(myDtKey));\n');
   source=replace(source,'\t\t\tif (!myParentPath.equals(resultDt.getCategoryPath())) {','\t\t\tif (resultDt == null) {\n\t\t\t\tMsg.error(this, "The copy moved the type " + myDt.getPathName() + ", which the latest version replaced or deleted");\n\t\t\t}\n\t\t\telse if (!myParentPath.equals(resultDt.getCategoryPath())) {');
   source=replace(source,'\t\tcatch (DuplicateNameException e) {\n\t\t\t// ignore - no change made\n\t\t}','\t\tcatch (DuplicateNameException e) {\n\t\t\tMsg.error(this, "Could not move the type " + dt.getPathName() + " to " + newPath + ", where the other version has one of that name");\n\t\t}');
   // A typedef whose base type is gone in the result was left out without a word.
   source=replace(source,'\t\t\t\tif (resolve(info.compID, dtm, info.ht) != null) {\n\t\t\t\t\tresolve(info.id, dtm, info.ht);\n\t\t\t\t}',`\t\t\t\tif (resolve(info.compID, dtm, info.ht) != null) {
					resolve(info.id, dtm, info.ht);
				}
				if (dtm.getDataType(info.id) instanceof TypeDef && info.ht.get(info.id) == null) unresolvedFixups.add(info);`);
   source=replace(source,'private DataType addComposite(long id, Composite myDt,','private DataType addComposite(long dataTypeID, Composite myDt,');
   source=replace(source,'\t\tupdateComposite(id, myDt, (Composite) newDt, resolvedDataTypes);','\t\tupdateComposite(dataTypeID, myDt, (Composite) newDt, resolvedDataTypes);');
   source=replace(source,'\t\tupdateHashTables(id, newDt, resolvedDataTypes);\n\t\treturn newDt;','\t\tupdateHashTables(dataTypeID, newDt, resolvedDataTypes);\n\t\treturn newDt;');
   source=replace(source,'\tprivate int getNumDefinedComponents(Composite c) {',`\tprivate static boolean sameSettings(ghidra.docking.settings.Settings one, ghidra.docking.settings.Settings two) {
		Set<String> names = new HashSet<>(Arrays.asList(one.getNames()));
		names.addAll(Arrays.asList(two.getNames()));
		for (String name : names)
			if (!Objects.equals(one.getValue(name), two.getValue(name))) return false;
		return true;
	}

	/** Names and comments; the types are compared by Ghidra. */
	private static boolean sameArguments(ParameterDefinition[] one, ParameterDefinition[] two) {
		if (one.length != two.length) return false;
		for (int i = 0; i < one.length; i++)
			if (!Objects.equals(one[i].getName(), two[i].getName()) ||
				!StringUtils.defaultString(one[i].getComment()).equals(StringUtils.defaultString(two[i].getComment()))) return false;
		return true;
	}

	private static void copySettings(ghidra.docking.settings.Settings from, ghidra.docking.settings.Settings to) {
		to.clearAllSettings();
		for (String name : from.getNames()) to.setValue(name, from.getValue(name));
	}

	/**
	 * Settings and description of an added type, which adding leaves out. The result can be an equal type the latest
	 * version added too, whose own values stay; different ones are reported.
	 */
	private void completeNewType(DataType source, DataType result) {
		boolean same = true;
		if (source instanceof Composite from && result instanceof Composite to) {
			DataTypeComponent[] mine = from.getDefinedComponents(), theirs = to.getDefinedComponents();
			for (int i = 0; i < mine.length && mine.length == theirs.length; i++)
				same &= addSettings(mine[i].getDefaultSettings(), theirs[i].getDefaultSettings());
		}
		if (source instanceof TypeDef && result instanceof TypeDef)
			same &= addSettings(source.getDefaultSettings(), result.getDefaultSettings());
		if (source instanceof Composite || source instanceof Enum) {
			String mine = StringUtils.defaultString(source.getDescription()), theirs = StringUtils.defaultString(result.getDescription());
			if (theirs.isEmpty() && !mine.isEmpty()) result.setDescription(mine);
			else same &= mine.isEmpty() || mine.equals(theirs);
		}
		if (!same) Msg.error(this, "Both versions added the type " + source.getPathName() + ", with different settings or descriptions");
	}

	private DataType addOrReplace(long id, DataType newDt, MyIdentityHashMap<Long, DataType> resolvedDataTypes) {
		if (resolvedDataTypes == myResolvedDts && !(newDt instanceof Pointer || newDt instanceof Array || newDt instanceof BuiltInDataType)) {
			DataType mine = dtms[MY].getDataType(id);
			DataType was = mine == null ? null : dtms[ORIGINAL].getDataType(mine.getDataTypePath());
			long wasID = was == null ? -1 : dtms[ORIGINAL].getID(was);
			DataType stays = was == null || dtms[MY].getDataType(wasID) != null ? null : dtms[RESULT].getDataType(wasID);
			if (stays != null) {
				if (dataTypeWasChanged(wasID, dtms[LATEST]) || dataTypeWasRenamed(wasID, dtms[LATEST]) || dataTypeWasMoved(wasID, dtms[LATEST])) {
					Msg.error(this, "The copy replaced the type " + mine.getPathName() + ", which the latest version changed");
				}
				else {
					try {
						return dtms[RESULT].replaceDataType(stays, newDt, true);
					}
					catch (DataTypeDependencyException e) {
						Msg.error(this, "Couldn't replace the type " + mine.getPathName() + ": " + e.getMessage());
					}
				}
			}
		}
		return dtms[RESULT].addDataType(newDt, DataTypeConflictHandler.DEFAULT_HANDLER);
	}

	private static boolean addSettings(ghidra.docking.settings.Settings from, ghidra.docking.settings.Settings to) {
		boolean same = true;
		for (String name : from.getNames()) {
			if (to.getValue(name) == null || !Arrays.asList(to.getNames()).contains(name)) to.setValue(name, from.getValue(name));
			else same &= Objects.equals(to.getValue(name), from.getValue(name));
		}
		return same;
	}

	private static void copyComponentSettings(Composite source, Composite dest) {
		DataTypeComponent[] from = source.getDefinedComponents(), to = dest.getDefinedComponents();
		if (from.length == to.length) for (int i = 0; i < from.length; i++) copySettings(from[i].getDefaultSettings(), to[i].getDefaultSettings());
	}

	private int getNumDefinedComponents(Composite c) {`);
   source=replace(source,'\t\t\tupdateUnion(sourceDtID, (Union) sourceDt, (Union) destDt, resolvedDataTypes);\n\t\t}\n',`\t\t\tupdateUnion(sourceDtID, (Union) sourceDt, (Union) destDt, resolvedDataTypes);
		}
		destDt.setDescription(sourceDt.getDescription());
		copyComponentSettings(sourceDt, destDt);
`);
   source=replace(source,'\t\tnewDt.setLastChangeTime(oldLastChangeTime);\n','\t\tcompleteNewType(myDt, newDt);\n\t\tnewDt.setLastChangeTime(oldLastChangeTime);\n');
   source=replace(source,'\t\t\tnewDt = addOrReplace(dataTypeID, newDt, resolvedDataTypes);\n\t\t\tupdateHashTables(','\t\t\tnewDt = addOrReplace(dataTypeID, newDt, resolvedDataTypes);\n\t\t\tcompleteNewType(dataType, newDt);\n\t\t\tupdateHashTables(');
   source=replace(source,'\t\t\t\t((Enum) resultDt).replaceWith(myDt);','\t\t\t\t((Enum) resultDt).replaceWith(myDt);\n\t\t\t\tresultDt.setDescription(myDt.getDescription());');
   source=replace(source,'\t\t\t\t\tresultDt = dtms[RESULT].replaceDataType(resultDt, myDt, true);','\t\t\t\t\tresultDt = dtms[RESULT].replaceDataType(resultDt, myDt, true);\n\t\t\t\t\tif (myDt instanceof TypeDef) copySettings(myDt.getDefaultSettings(), resultDt.getDefaultSettings());');
   source=replace(source,'\t\tdestDt.setVarArgs(sourceHasVarArgs);',`\t\tdestDt.setVarArgs(sourceHasVarArgs);
		destDt.setComment(sourceFunctionDefDt.getComment());
		try {
			destDt.setCallingConvention(sourceFunctionDefDt.getCallingConventionName());
		}
		catch (InvalidInputException e) {
			Msg.error(this, "Couldn't set the calling convention of " + destDt.getPathName() + ": " + e.getMessage());
		}`);
  }
  // These mergers log a conflict they cannot display and go on, which keeps the latest version and drops the copy's edit
  // (#225). Without a listing panel they reach showListingMergePanel, which refuses the merge.
  else if(name.endsWith('/FunctionMerger.java')){
   source=replace(source,'SwingUtilities.invokeAndWait(() -> listingPanel.setBottomComponent(conflictPanel));','if (listingPanel != null) SwingUtilities.invokeAndWait(() -> listingPanel.setBottomComponent(conflictPanel));');
   source=replace(source,'SwingUtilities.invokeLater(() -> {\n\t\t\t\t// Set background color','if (listingPanel != null) SwingUtilities.invokeLater(() -> {\n\t\t\t\t// Set background color');
   // Taking a function from the copy also took its namespace, undoing a move by the latest version. The symbol merger, which
   // comes later, moves a function only the copy moved, and finds the conflict when both did. It does not see a function
   // whose symbol is new on one side (created by both, or created again).
   source=replace(source,'\t\t\t\t\tNamespace ns =\n\t\t\t\t\t\tlistingMergeManager.resolveNamespace(origP, origF.getParentNamespace());\n\t\t\t\t\tresultF.setParentNamespace(ns);',`\t\t\t\t\tNamespace ns = origP == programs[MY] ? mergedNamespace(entryPoint)
							: listingMergeManager.resolveNamespace(origP, origF.getParentNamespace());
					resultF.setParentNamespace(ns);`);
   source=replace(source,'\tprivate void setFunctionsNamespaces(ProgramMerge pgmMerge,',`\tprivate Namespace mergedNamespace(Address entry) throws DuplicateNameException, InvalidInputException {
		Function base = functionManagers[ORIGINAL].getFunctionAt(entry), latest = functionManagers[LATEST].getFunctionAt(entry);
		Function mine = functionManagers[MY].getFunctionAt(entry);
		Namespace myNs = mine.getParentNamespace();
		// An unnamed thunk was in the namespace of the target it no longer has.
		if (base != null && base.isThunk() && base.getSymbol().getSource() == ghidra.program.model.symbol.SourceType.DEFAULT && latest != null && latest.getSymbol().getSource() == ghidra.program.model.symbol.SourceType.DEFAULT &&
			!ghidra.program.util.ProgramDiff.isEquivalentThunk(base, mine)) return listingMergeManager.resolveNamespace(programs[MY], myNs);
		if (latest == null) return listingMergeManager.resolveNamespace(programs[MY], myNs);
		Namespace latestNs = latest.getParentNamespace();
		if (!sameSymbol(base, latest, mine)) {
			boolean movedMine = base == null ? !myNs.isGlobal() : base.getParentNamespace().getID() != myNs.getID();
			boolean movedLatest = base == null ? !latestNs.isGlobal() : base.getParentNamespace().getID() != latestNs.getID();
			if (movedMine && movedLatest && !myNs.getName(true).equals(latestNs.getName(true)))
				Msg.error(this, "The function at " + entry + " is in " + latestNs.getName(true) + " in the latest version and in " + myNs.getName(true) + " in the copy");
			if (movedMine) return listingMergeManager.resolveNamespace(programs[MY], myNs);
		}
		return listingMergeManager.resolveNamespace(programs[LATEST], latestNs);
	}

	private static boolean sameSymbol(Function base, Function latest, Function mine) {
		return base != null && base.getSymbol().getID() == latest.getSymbol().getID() && base.getSymbol().getID() == mine.getSymbol().getID();
	}

	private void setFunctionsNamespaces(ProgramMerge pgmMerge,`);
   source=replace(source,'\t\t\tif (latestIsThunk || myIsThunk) {\n\t\t\t\tdetermineThunkConflicts(functions, monitor);\n\t\t\t\tcontinue;\n\t\t\t}\n\n\t\t\tdetermineFunctionConflicts(functions, false, monitor);\n',`\t\t\tif (latestIsThunk || myIsThunk) {
				determineThunkConflicts(functions, monitor);
				continue;
			}

			determineFunctionConflicts(functions, false, monitor);
			if (functions[RESULT] == null || functions[LATEST] == null || functions[MY] == null) continue;
			if (!sameSymbol(functions[ORIGINAL], functions[LATEST], functions[MY])) {
				try {
					functions[RESULT].setParentNamespace(mergedNamespace(entry));
				}
				catch (DuplicateNameException | InvalidInputException | CircularDependencyException e) {
					Msg.error(this, "Couldn't set the namespace of the function at " + entry + ": " + e.getMessage());
				}
			}
			if (functions[ORIGINAL] == null) continue;
			// Custom storage belongs to the side that switched it; merging a parameter switches it back.
			Function side = functions[ORIGINAL].hasCustomVariableStorage() != functions[MY].hasCustomVariableStorage() ? functions[MY] : functions[LATEST];
			if (functions[RESULT].hasCustomVariableStorage() != side.hasCustomVariableStorage()) {
				functions[RESULT].setCustomVariableStorage(side.hasCustomVariableStorage());
				boolean same = functions[RESULT].getReturn().getVariableStorage().equals(side.getReturn().getVariableStorage()) &&
					functions[RESULT].getParameterCount() == side.getParameterCount();
				for (int i = 0; same && i < side.getParameterCount(); i++)
					same = functions[RESULT].getParameter(i).getVariableStorage().equals(side.getParameter(i).getVariableStorage());
				if (!same) Msg.error(this, "One version switched custom storage of the function at " + entry + " and the other changed its variables");
			}
`);
  }
  // An open program kept the tags it had published as its new ones, and brought them back when another side deleted them.
  else if(name.endsWith('/ProgramDBChangeSet.java'))source=replace(source,'\tvoid clearAll() {\n','\tvoid clearAll() {\n\t\tchangedTagIds.clear();\n\t\taddedTagIds.clear();\n');
  // It cleared data whose type had grown and then left out, without a word, what no longer fitted.
  else if(name.endsWith('/CodeUnitMerger.java')){
   source=replace(source,'\t\tupdateProgress(25);\n','\t\tupdateProgress(25);\n\t\tmyCUSet = withoutSameData(myCUSet, myPgm);\n\t\tlatestCUSet = withoutSameData(latestCUSet, latestPgm);\n');
   // Only code units whose bytes both sides changed; the two versions are compared wherever the copy changed something.
   source=replace(source,'conflictBytes = new AddressSet(diffLatestMy.getDifferences(byteFilter, monitor));','conflictBytes = new AddressSet(diffLatestMy.getDifferences(byteFilter, monitor).intersect(listingMergeMgr.wholeCodeUnits(latestByteSet)).intersect(listingMergeMgr.wholeCodeUnits(myByteSet)));');
   source=replace(source,'\t\t\tcatch (CodeUnitInsertionException exc) {\n\t\t\t}','\t\t\tcatch (CodeUnitInsertionException exc) {\n\t\t\t\tMsg.error(this, "The code unit at " + cu.getMinAddress() + " (" + cu + ") does not fit into the merged program: " + exc.getMessage());\n\t\t\t}');
   source=replace(source,'\tprivate void getByteSets(TaskMonitor monitor)',`\t/** A data unit whose type was only edited is the same unit: the types are merged by now. */
	private AddressSetView withoutSameData(AddressSetView changed, Program side) {
		AddressSet left = new AddressSet(changed);
		for (Data now : side.getListing().getDefinedData(changed, true)) {
			Data was = originalPgm.getListing().getDefinedDataAt(now.getMinAddress());
			if (was == null || now.getDataType() instanceof BuiltInDataType) continue;
			long id = side.getDataTypeManager().getID(now.getDataType());
			if (id != originalPgm.getDataTypeManager().getID(was.getDataType()) || !java.util.Arrays.equals(now.getNames(), was.getNames())) continue;
			boolean same = true;
			for (String name : now.getNames()) same &= java.util.Objects.equals(now.getValue(name), was.getValue(name));
			Data merged = resultPgm.getListing().getDefinedDataAt(now.getMinAddress());
			boolean there = now.getLength() <= was.getLength() || merged != null && merged.getLength() == now.getLength();
			if (same) left.delete(now.getMinAddress(), there ? now.getMaxAddress() : was.getMaxAddress());
		}
		return left;
	}

	private void getByteSets(TaskMonitor monitor)`);
  }
  else if(name.endsWith('/SymbolMerger.java')){
   source=replace(source,'\t\t\t\taddSymbol(mySym);\n','\t\t\t\taddSymbol(mySym);\n\t\t\t\tSymbol added = getResultSymbolFromMySymbol(mySym);\n\t\t\t\tif (added != null && mySym.isPinned()) added.setPinned(true);\n');
   source=replace(source,'\t\t\t\telse {\n\t\t\t\t\tresultSym.setNamespace(desiredNs); // Moved to new namespace only in My.','\t\t\t\telse if (renamedInMy) {\n\t\t\t\t\tresultSym.setNamespace(desiredNs); // Moved to new namespace only in My.');
   for(const panel of ['conflictPanel','emptyConflictPanel'])source=replace(source,'\t\t\t\t\t\tlistingPanel.setBottomComponent('+panel+');','\t\t\t\t\t\tif (listingPanel != null) listingPanel.setBottomComponent('+panel+');');
   source=replace(source,'\t\t\t\t\tlistingPanel.clearAllBackgrounds();','\t\t\t\t\tif (listingPanel == null) return;\n\t\t\t\t\tlistingPanel.clearAllBackgrounds();');
  }
  else if(name.endsWith('/FunctionTagListingMerger.java')){
   // A thunk goes with its target, which no other merger reports for its tags.
   source=replace(source,'\t\t\tif (function == null) {\n\t\t\t\tcontinue;','\t\t\tif (function == null) {\n\t\t\t\tif (programAddedTo == myPgm && myPgm.getFunctionManager().getFunctionAt(addr) != null && !getTagsAddedToFunction(myPgm, addr).isEmpty()) Msg.error(this, "The copy tagged the function at " + addr + ", which the latest version deleted");\n\t\t\t\tcontinue;');
   // Ghidra carried only tags added to a function, not those taken off it.
   source=replace(source,'\t\t\t// Get all the tags added to the function and compare against\n',`\t\t\tFunction mine = myPgm.getFunctionManager().getFunctionAt(addr);
			Function original = originalPgm.getFunctionManager().getFunctionAt(addr);
			if (programAddedTo == myPgm && mine != null && original != null) {
				Set<Long> takenOff = new HashSet<>();
				for (FunctionTag tag : original.getTags()) takenOff.add(tag.getId());
				for (FunctionTag tag : mine.getTags()) takenOff.remove(tag.getId());
				for (FunctionTag tag : new ArrayList<>(function.getTags()))
					if (takenOff.contains(tag.getId())) function.removeTag(tag.getName());
			}

			// Get all the tags added to the function and compare against
`);
   // Tags are compared by name and comment, so an edited one looked deleted. By id it is the same tag, to be assigned under
   // its merged name.
   source=replace(source,'\t\toriginalTags.removeAll(programTags);\n','\t\toriginalTags.removeAll(programTags);\n\t\toriginalTags.removeIf(tag -> myFunctionManagerDB.getFunctionTagManager().getFunctionTag(tag.getId()) != null);\n');
   source=replace(source,'\t\t\ttags.removeAll(originalTags);\n','\t\t\ttags.removeIf(tag -> originalTags.stream().anyMatch(was -> was.getId() == tag.getId()));\n');
   source=replace(source,'\t\t\t\tfunction.addTag(tag.getName());',`\t\t\t\tFunctionTag merged = originalPgm.getFunctionManager().getFunctionTagManager().getFunctionTag(tag.getId()) == null ? null
						: functionManager.getFunctionTagManager().getFunctionTag(tag.getId());
				function.addTag(merged == null ? tag.getName() : merged.getName());`);
   // The shared difference covers only what the copy changed too: a tag the copy deleted and the latest version gave to
   // another function was dropped without the conflict this merger has for it.
   source=replace(source,'\t\tAddressSetView latestChangedAddresses = listingMergeMgr.diffOriginalLatest\n\t\t\t\t.getDifferences(new ProgramDiffFilter(diffType), monitor);\n','');
   source=replace(source,'\t\t// Loop over all changed addresses in My and see if any added tags are in the \n',`\t\tAddressSetView latestChangedAddresses = (myDeletedTags.isEmpty() ? listingMergeMgr.diffOriginalLatest
				: new ProgramDiff(originalPgm, latestPgm, listingMergeMgr.latestSet))
				.getDifferences(new ProgramDiffFilter(diffType), monitor);

		// Loop over all changed addresses in My and see if any added tags are in the 
`);
   source=replace(source,'\t\t\t\t\tlistingPanel.setBottomComponent(conflictPanel);','\t\t\t\t\tif (listingPanel != null) listingPanel.setBottomComponent(conflictPanel);');
   source=replace(source,'\t\t\t\t\tlistingPanel.clearAllBackgrounds();','\t\t\t\t\tif (listingPanel == null) return;\n\t\t\t\t\tlistingPanel.clearAllBackgrounds();');
  }
  else if(name.endsWith('/ExternalFunctionMerger.java')){
   for(const panel of ['conflictInfoPanel','listingConflictInfoPanel'])source=replace(source,'listingMergePanel.setTopComponent('+panel+');','if (listingMergePanel != null) listingMergePanel.setTopComponent('+panel+');');
   source=replace(source,'Swing.runNow(() -> listingPanel.setBottomComponent(conflictPanel));','if (listingPanel != null) Swing.runNow(() -> listingPanel.setBottomComponent(conflictPanel));');
   source=replace(source,'final Pair<List<Variable>, List<Variable>> pair, final TaskMonitor monitor) {\n\n\t\tgetEmptyScrollingListChoicesPanel();','final Pair<List<Variable>, List<Variable>> pair, final TaskMonitor monitor) {\n\n'+storageConflict('functions[MY].getName(true)')+'\t\tgetEmptyScrollingListChoicesPanel();');
   // Its own panel shows two listings, which needs a display.
   source=replace(source,'\t\t\tif (addConflictPanel == null) {','\t\t\tif (listingMergePanel == null) mergeManager.showComponent(new javax.swing.JLabel(mySymbol.getName(true) + " was added by both"), "External", null);\n\t\t\tif (addConflictPanel == null) {');
  }
  else if(name.endsWith('/AbstractFunctionMerger.java')){
   source=replace(source,'SwingUtilities.invokeAndWait(() -> listingPanel.setBottomComponent(conflictPanel));\n\t\t\tSwingUtilities.invokeLater(() -> {','if (listingPanel != null) SwingUtilities.invokeAndWait(() -> listingPanel.setBottomComponent(conflictPanel));\n\t\t\tif (listingPanel != null) SwingUtilities.invokeLater(() -> {');
   source=replace(source,'final Pair<List<Variable>, List<Variable>> pair, final TaskMonitor monitor) {\n\n\t\tgetEmptyScrollingListChoicesPanel();','final Pair<List<Variable>, List<Variable>> pair, final TaskMonitor monitor) {\n\n'+storageConflict('entryPt')+'\t\tgetEmptyScrollingListChoicesPanel();');
   // One side's new name against the other side's return to the default one was settled for the name without a word.
   source=replace(source,'\t\t// Otherwise both changed the name. If LATEST or MY is a default then keep the other name.\n','\t\tif (functions[ORIGINAL] != null && !originalIsDefault && (latestIsDefault || myIsDefault)) return true;\n\t\t// Otherwise both changed the name. If LATEST or MY is a default then keep the other name.\n');
   // A variable only one side changed is no conflict with its unchanged self on the other side.
   source=replace(source,'new FunctionVariableStorageConflicts(functions[LATEST], functions[MY],','new FunctionVariableStorageConflicts(functions[LATEST], functions[MY], functions[ORIGINAL],');
   // Deleted by one side and given another type by the other, so that it lies elsewhere: both looked deleted.
   source=replace(source,'\t\t\tint latestMyChanges = getVariableDiffs(latestVar, myVar);\n\t\t\tif (latestMyChanges == 0) {',`\t\t\tif (origVar != null && latestVar == null && myVar == null && isReplaced(origVar, latestLocals) != isReplaced(origVar, myLocals))
				Msg.error(this, "Variable " + origVar.getName() + " of the function at " + entry + " was deleted in one version and changed in the other");
			int latestMyChanges = getVariableDiffs(latestVar, myVar);
			if (latestMyChanges == 0) {`);
   source=replace(source,'\tList<LocalVariableConflict> determineLocalVariableInfoConflicts(Function[] functions,',`\tprivate static boolean isReplaced(Variable was, Variable[] locals) {
		for (Variable now : locals) if (now.getVariableStorage().intersects(was.getVariableStorage())) return true;
		return false;
	}

	List<LocalVariableConflict> determineLocalVariableInfoConflicts(Function[] functions,`);
   source=report(source,'showResolveErrors(final String title) ','errorBuf',true);
   source=report(source,'showResolveInfo(final String title) ','infoBuf',false);
  }
  else {
   source=replace(source,'sb.append("Read = ");\n\t\tsb.append(block.isExecute());','sb.append("Read = ");\n\t\tsb.append(block.isRead());');
   source=replace(source,'\t\tif (!isCommentConflict(index)) {\n\t\t\tString myComment',`\t\tString mySource = myBlocks[index].getSourceName(), origSource = origBlocks[index].getSourceName();
		if (!java.util.Objects.equals(mySource, origSource)) {
			String latestSource = latestBlocks[index].getSourceName();
			if (java.util.Objects.equals(latestSource, origSource)) resultBlocks[index].setSourceName(mySource);
			else if (!java.util.Objects.equals(latestSource, mySource))
				Msg.error(this, "Both versions changed the source name of block " + myBlocks[index].getName() + ": '" + latestSource + "' and '" + mySource + "'");
		}
		if (!isCommentConflict(index)) {
			String myComment`);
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

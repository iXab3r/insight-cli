package db;

import db.buffers.InsightBlockTransfer;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Program;

/**
 * `of` and `content` read a whole database and are for the two places where the coordinator itself copies or
 * converts one (initial publication, legacy migration). Native checkouts are identified by `saved` and `version`.
 */
public final class InsightNativeFingerprint {
    public static String of(Program p)throws Exception {
        if(p.isChanged())throw new IllegalStateException("Program has unsaved changes");
        return InsightBlockTransfer.fingerprint(((ProgramDB)p).getDBHandle().getBufferMgr().getSourceFile());
    }
    /**
     * Identity of one saved state of a local file, from what Ghidra itself keeps: the file, its base version and
     * the version of its local buffer file, which Ghidra advances on every save. No bytes are read.
     * It names a saved state so that a later request can tell whether it still looks at the same one; it says
     * nothing about content, and whether a checkout holds work is Ghidra's own `modifiedSinceCheckout()`.
     */
    public static String saved(Program p)throws Exception {
        if(p.isChanged())throw new IllegalStateException("Program has unsaved changes");
        var file=p.getDomainFile();Object source=((ProgramDB)p).getDBHandle().getBufferMgr().getSourceFile();
        // A repository item (no local file) is one immutable version; the database is never read to name a state.
        if(!(source instanceof db.buffers.LocalManagedBufferFile local))return version(file.getFileID(),file.getVersion());
        // Only what the local project knows: a worker's project is not connected to the repository server.
        return identity("local|"+file.getFileID()+"|"+(file.isCheckedOut()?"base "+file.getVersion():"private")+"|"+local.getVersion());
    }
    /** The version of a program's local buffer file, which Ghidra advances on every save; -1 without a local file. */
    public static long localVersion(Program p){
        Object source=((ProgramDB)p).getDBHandle().getBufferMgr().getSourceFile();
        return source instanceof db.buffers.LocalManagedBufferFile local?local.getVersion():-1;
    }
    /** Identity of one immutable version of a repository item. */
    public static String version(String fileId,int version)throws Exception {return identity("server|"+fileId+"|"+version);}
    private static String identity(String value)throws Exception {
        return java.util.HexFormat.of().formatHex(java.security.MessageDigest.getInstance("SHA-256").digest(("insight-saved-state-v1|"+value).getBytes(java.nio.charset.StandardCharsets.UTF_8)));
    }
    /**
     * Every saved record except what opening a program writes by itself: the derived Metadata table, rebuilt
     * from options on save, and the GUI's "Should Ask To Analyze" flag. Stored file bytes are included; memory
     * block bytes are in chained buffers too, so callers also require an equal program identity.
     */
    public static String content(Program p)throws Exception {
        DBHandle db=((ProgramDB)p).getDBHandle();
        var hash=java.security.MessageDigest.getInstance("SHA-256");
        var tables=new java.util.TreeMap<String,Table>();
        for(Table table:db.getTables())if(!table.getName().equals("Metadata"))tables.put(table.getName(),table);
        for(Table table:tables.values()){
            boolean properties=table.getName().equals("Property Table");Schema schema=table.getSchema();
            add(hash,table.getName().getBytes(java.nio.charset.StandardCharsets.UTF_8));
            add(hash,(schema.getVersion()+"|"+schema.getKeyName()+"|"+String.join("|",schema.getFieldNames())+"|"+java.util.Arrays.stream(schema.getFields()).map(f->f.getClass().getName()).toList()).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            var records=table.iterator();
            while(records.hasNext()){
                DBRecord record=records.next();
                if(properties&&record.getKeyField() instanceof StringField key&&"Program Information.Should Ask To Analyze".equals(key.getString()))continue;
                add(hash,record.getKeyField().getBinaryData());
                for(int i=0;i<record.getColumnCount();i++){Field field=record.getFieldValue(i);add(hash,field==null||field.isNull()?null:field.getBinaryData());}
            }
            hash.update((byte)2);
        }
        var files=p.getMemory().getAllFileBytes();
        for(int i=0;i<files.size();i++){
            var file=files.get(i);long size=file.getSize();
            add(hash,(i+"|"+file.getFilename()+"|"+size).getBytes(java.nio.charset.StandardCharsets.UTF_8));
            for(long at=0;at<size;at+=1<<20){
                byte[] original=new byte[(int)Math.min(1<<20,size-at)],modified=new byte[original.length];
                if(file.getOriginalBytes(at,original)!=original.length||file.getModifiedBytes(at,modified)!=modified.length)throw new java.io.IOException("Incomplete stored file bytes");
                add(hash,original);add(hash,modified);
            }
        }
        return java.util.HexFormat.of().formatHex(hash.digest());
    }
    private static void add(java.security.MessageDigest hash,byte[] value){
        hash.update((byte)(value==null?0:1));if(value==null)return;
        hash.update(java.nio.ByteBuffer.allocate(4).putInt(value.length).array());hash.update(value);
    }
    public static String of(DBHandle db)throws Exception{return InsightBlockTransfer.fingerprint(db.getBufferMgr().getSourceFile());}
}

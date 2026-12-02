package db;

import db.buffers.InsightBlockTransfer;
import ghidra.program.database.ProgramDB;
import ghidra.program.model.listing.Program;

/** Saved native buffers only; never fabricates or replaces native ancestry/change sets. */
public final class InsightNativeFingerprint {
    public static String of(Program p)throws Exception {
        if(p.isChanged())throw new IllegalStateException("Program has unsaved changes");
        return InsightBlockTransfer.fingerprint(((ProgramDB)p).getDBHandle().getBufferMgr().getSourceFile());
    }
    private static final java.util.Map<Object,String> SAVED=java.util.Collections.synchronizedMap(new java.util.WeakHashMap<>());
    /**
     * The same fingerprint for a long-lived worker, hashed once per saved state. The buffer manager reads its
     * source file and never writes it: every save writes another file and installs that as the new source object.
     * The same source object therefore names the same saved buffers, and its fingerprint is remembered for as
     * long as that object lives. Helpers that prove bytes for publication keep hashing with {@link #of}.
     */
    public static String saved(Program p)throws Exception {
        if(p.isChanged())throw new IllegalStateException("Program has unsaved changes");
        Object source=((ProgramDB)p).getDBHandle().getBufferMgr().getSourceFile();
        if(source==null)throw new IllegalStateException("Program has no saved buffers");
        String known=SAVED.get(source);if(known!=null)return known;
        String fingerprint=InsightBlockTransfer.fingerprint((db.buffers.BufferFile)source);
        // A save that completed while hashing installed another source; only an unchanged one is remembered.
        if(p.isChanged()||((ProgramDB)p).getDBHandle().getBufferMgr().getSourceFile()!=source)throw new IllegalStateException("Saved native view changed while hashing");
        SAVED.put(source,fingerprint);return fingerprint;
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

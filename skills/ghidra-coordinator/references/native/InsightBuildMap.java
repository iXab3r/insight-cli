import ghidra.app.util.PseudoInstruction;
import ghidra.program.disassemble.DisassemblerContextImpl;
import ghidra.program.model.address.*;
import ghidra.program.model.lang.*;
import ghidra.program.model.listing.Program;
import ghidra.program.model.mem.*;
import ghidra.program.model.scalar.Scalar;
import ghidra.program.util.ProgramContextImpl;
import java.nio.charset.StandardCharsets;
import java.util.*;
import java.util.concurrent.*;
import java.util.concurrent.atomic.AtomicInteger;

/**
 * Address map from one build of an x64 PE program to the next (#224), made from the two images alone.
 *
 * The code is cut into pieces (the functions of .pdata, and what lies between them) and disassembled by Ghidra with the
 * addresses masked. Pieces are paired by equal code, by what they refer to, by their callers and by their place between
 * paired neighbours; the data is paired from the code that names it, by equal contents. Every pair is `certain` or
 * `tentative`, because a name on a wrong function is worse than none. Functions that differ in numbers only (message
 * ids, field offsets) are alike: a number can move from one to the next, so it never makes a pair certain. The same holds
 * for references out of repeated code: only a place that is unique in its function votes with full weight.
 * All addresses are offsets from the image base.
 */
final class InsightBuildMap {
    static final int NONE=0,TENTATIVE=1,CERTAIN=2;
    /** What a pair of pieces is: the same code, the same commands with other numbers, or other code. */
    static final byte SAME=0,NUMBERS=1,CHANGED=2;

    // ---------------------------------------------------------------- the image

    static final class Image {
        final byte[] b;final long base;final int size;
        int[] from,to;boolean[] exec,write,skip;String[] name;
        final BitSet rel=new BitSet();boolean stripped;
        /** begin, end, unwind information of every entry of .pdata, in order. */
        int[][] functions;
        final Map<Integer,String> imports=new HashMap<>(),exports=new HashMap<>();final int entry;
        /** Import by name: its slot, its entry in the table of names, and the name itself. */
        final Map<String,int[]> importPlaces=new HashMap<>();
        /** `mapped`: the file as loaded, with 32 spare bytes at the end. */
        Image(byte[] mapped,long base){
            b=mapped;this.base=base;size=mapped.length-32;
            int pe=i4(0x3c),n=i2(pe+6),o=pe+24+i2(pe+20),dirs=pe+24+112;
            if(i4(pe)!=0x4550||i2(pe+4)!=0x8664||i2(pe+24)!=0x20b)throw new InsightWcOps.Refusal("invalid","Only x64 PE programs can be derived");
            from=new int[n];to=new int[n];exec=new boolean[n];write=new boolean[n];skip=new boolean[n];name=new String[n];
            for(int i=0;i<n;i++,o+=40){
                name[i]=new String(b,o,8,StandardCharsets.ISO_8859_1).replace("\0","");from[i]=i4(o+12);to[i]=Math.min(size,from[i]+Math.max(i4(o+8),1));
                int flags=i4(o+36);exec[i]=(flags&0x20000000)!=0;write[i]=(flags&0x80000000)!=0;
                for(int d:new int[]{2,3,5})if(i4(dirs+d*8)==from[i])skip[i]=true;
            }
            int at=i4(dirs+40),end=at+i4(dirs+44);stripped=at==0;
            while(at!=0&&at<end){int page=i4(at),length=i4(at+4);if(length<8)break;for(int e=at+8;e<at+length;e+=2){int w=i2(e);if(w>>12==10&&page+(w&4095)<size)rel.set(page+(w&4095));}at+=length;}
            var list=new TreeMap<Integer,int[]>();at=i4(dirs+24);end=at+i4(dirs+28);
            for(;at!=0&&at+12<=end;at+=12){int x=i4(at),y=i4(at+4);if(x>0&&y>x&&y<=size&&section(x)>=0)list.merge(x,new int[]{x,y,i4(at+8)},(p,q)->p[1]>=q[1]?p:q);}
            functions=list.values().toArray(new int[0][]);
            for(at=i4(dirs+8);at!=0&&i4(at+12)!=0;at+=20){
                String dll=text(i4(at+12)).toLowerCase(Locale.ROOT);int names=i4(at)!=0?i4(at):i4(at+16),slot=i4(at+16);
                for(long v;(v=i8(names))!=0;names+=8,slot+=8){String name=dll+"!"+(v<0?"#"+(v&0xffff):text((int)v+2));imports.put(slot,name);importPlaces.put(name,new int[]{slot,names,v<0?0:(int)v});}
            }
            at=i4(dirs);if(at!=0)for(int i=0;i<i4(at+24);i++)exports.merge(i4(i4(at+28)+i2(i4(at+36)+i*2)*4),text(i4(i4(at+32)+i*4)),(p,q)->p+" "+q);
            entry=i4(pe+40);
        }
        static Image of(Program program){
            long base=program.getImageBase().getOffset();int top=0;var space=program.getAddressFactory().getDefaultAddressSpace();
            var blocks=new ArrayList<MemoryBlock>();
            for(MemoryBlock block:program.getMemory().getBlocks()){
                long v=block.getStart().getOffset()-base;
                if(block.isOverlay()||block.getStart().getAddressSpace()!=space||v<0||v+block.getSize()>0x7fff0000L)continue;
                blocks.add(block);top=Math.max(top,(int)(v+block.getSize()));
            }
            byte[] mapped=new byte[top+32];
            try{for(MemoryBlock block:blocks)if(block.isInitialized())block.getBytes(block.getStart(),mapped,(int)(block.getStart().getOffset()-base),(int)block.getSize());}
            catch(MemoryAccessException unreadable){throw new IllegalStateException(unreadable);}
            return new Image(mapped,base);
        }
        /** Entries of .pdata that continue the function of another one (chained unwind information). */
        Set<Integer> continued(){var out=new HashSet<Integer>();for(int[] f:functions)if(f[2]>0&&f[2]<size&&(b[f[2]]>>3&4)!=0)out.add(f[0]);return out;}
        int i2(int p){return b[p]&255|(b[p+1]&255)<<8;}
        int i4(int p){return b[p]&255|(b[p+1]&255)<<8|(b[p+2]&255)<<16|b[p+3]<<24;}
        long i8(int p){return i4(p)&0xffffffffL|(long)i4(p+4)<<32;}
        String text(int p){int e=p;while(b[e]!=0)e++;return new String(b,p,e-p,StandardCharsets.ISO_8859_1);}
        /** The address a pointer at `p` holds, or -1. */
        int pointer(int p){
            if(!(rel.get(p)||stripped&&(p&7)==0))return -1;
            long v=i8(p)-base;return v>0&&v<size?(int)v:-1;
        }
        int section(int v){for(int i=0;i<from.length;i++)if(v>=from[i]&&v<to[i])return i;return -1;}
        boolean code(int v){int s=section(v);return s>=0&&exec[s];}
        boolean data(int v){int s=section(v);return s>=0&&!exec[s]&&!skip[s];}
        /** Length in bytes of the text at `p` (ASCII or UTF-16, at least four letters, ended by zero), or 0. */
        int string(int p){
            int e=p;while(e<size&&letter(b[e]))e++;if(e-p>=4&&b[e]==0)return e-p;
            e=p;while(e+1<size&&letter(b[e])&&b[e+1]==0)e+=2;return e-p>=8&&b[e]==0&&b[e+1]==0?e-p:0;
        }
        /** What a reference to data points at, as far as the contents tell; 0 when they do not. */
        long content(int v){
            String name=imports.get(v);if(name!=null)return mix(3,name.hashCode())|1;
            int s=section(v);if(s<0||exec[s]||skip[s])return 0;
            int length=string(v);if(length>0){long h=mix(5,length);for(int i=0;i<length;i++)h=mix(h,b[v+i]);return h|1;}
            if(write[s]||pointer(v)>=0||v+4>to[s])return 0;
            return mix(9,i4(v))|1;
        }
        static boolean letter(byte v){return v>=32&&v<127||v==9||v==10||v==13;}
    }
    static long mix(long h,long v){h=(h^v)*0x9E3779B97F4A7C15L;return h^h>>>29;}

    // ---------------------------------------------------------------- disassembly

    /**
     * Where a command keeps an address: `rel` field of 4 bytes relative to its end, `disp` displacement to a register;
     * `numbers` has a bit for every byte of its numbers.
     */
    record Form(int rel,int disp,int numbers,boolean filler){}
    /** Disassembles pieces of one image with Ghidra; one per thread. The arrays hold the last piece. */
    static final class Decoder {
        final Image m;final Language language;final AddressSpace space;final ProgramContextImpl context;final ConcurrentMap<InstructionPrototype,Form> forms;
        int count,weight;int[] at=new int[256];
        /** Every command without addresses, and also without numbers. */
        long[] token=new long[256],shape=new long[256];
        int refs;int[] target=new int[256],owner=new int[256];
        /** What a reference to data points at (0: nothing that tells); `named`: a text or an import. */
        long[] content=new long[256];boolean[] named=new boolean[256];
        /** Starts of jump tables: `known` from the start, and those the code of the piece names. */
        final Set<Integer> known,tables=new HashSet<>();
        Decoder(Image m,Language language,ConcurrentMap<InstructionPrototype,Form> forms,Set<Integer> known){
            this.m=m;this.known=known;this.language=language;this.forms=forms;space=language.getDefaultSpace();context=new ProgramContextImpl(language);language.applyContextSettings(context);
        }
        void ref(int v){
            if(refs==target.length){target=Arrays.copyOf(target,refs*2);owner=Arrays.copyOf(owner,refs*2);content=Arrays.copyOf(content,refs*2);named=Arrays.copyOf(named,refs*2);}
            target[refs]=v;owner[refs]=count;content[refs]=m.content(v);named[refs++]=m.imports.containsKey(v)||m.data(v)&&m.string(v)>0;
        }
        private boolean table(int v){return tables.contains(v)||known.contains(v);}
        void add(int o,long h,long g){if(count==at.length){at=Arrays.copyOf(at,count*2);token=Arrays.copyOf(token,count*2);shape=Arrays.copyOf(shape,count*2);}at[count]=o;token[count]=h;shape[count++]=g;}
        /** Per reference: whether the commands around it are found once in this piece. */
        boolean[] unique(){
            long[] around=new long[count],sorted;long[] g=Arrays.copyOf(shape,count);
            for(int r=0;r<refs;r++)if(owner[r]<count&&named[r])g[owner[r]]=mix(g[owner[r]],content[r]);
            for(int i=0;i<count;i++){long h=1;for(int k=i-2;k<=i+2;k++)h=mix(h,k<0||k>=count?0:g[k]);around[i]=h;}
            sorted=around.clone();Arrays.sort(sorted);boolean[] out=new boolean[refs];
            for(int r=0;r<refs;r++){int i=Arrays.binarySearch(sorted,around[owner[r]]);out[r]=(i==0||sorted[i-1]!=sorted[i])&&(i+1==count||sorted[i+1]!=sorted[i]);}
            return out;
        }
        /** An address in the code: inside the piece it is part of the code, else a reference. */
        long place(int v,int begin,int end){if(v>=begin&&v<end)return v-begin+1000;ref(v);return 7;}
        void piece(int begin,int end){
            count=refs=weight=0;tables.clear();var flow=new DisassemblerContextImpl(context);flow.flowStart(space.getAddress(m.base+begin));
            int last=0;
            for(int o=begin;o<end;){
                if(table(o)){
                    int next=o;
                    // Entries are places in this part of the code, up to the next table or the end.
                    while(next+4<=end&&(next==o||!table(next))){int v=m.i4(next);if(!m.code(v)||Math.abs(v-begin)>0x100000)break;long h=mix(91,place(v,begin,end));add(next,h,h);next+=4;}
                    if(next>o){o=next;last=count;continue;}
                }
                var bytes=Arrays.copyOfRange(m.b,o,Math.min(o+16,m.b.length));Address address=space.getAddress(m.base+o);
                int length=1;long h=17,g=0;boolean filler=false;
                try{
                    var buffer=new ByteMemBufferImpl(address,bytes,false);InstructionPrototype prototype=language.parse(buffer,flow,false);
                    // Data read as code can be one endless row of prefixes.
                    if(prototype.getLength()>15)throw new UnknownInstructionException();length=prototype.getLength();
                    Form form=forms.get(prototype);if(form==null)forms.put(prototype,form=form(prototype,flow,address,bytes));
                    filler=form.filler;int skip=-1,free=length;
                    if(form.rel>=0){
                        int v=m.i4(o+form.rel)+o+length;
                        if(v>0&&v<m.size){skip=form.rel;h=mix(h,place(v,begin,end));}
                    }else if(form.disp>=0){
                        // [register + offset from the image base]: a table of the compiler. Offsets in structures are smaller.
                        int v=m.i4(o+form.disp);
                        if(v>=0x10000&&v<m.size&&m.section(v)>=0){skip=form.disp;h=mix(h,place(v,begin,end)+3);if(m.code(v)&&v>o)tables.add(v);}
                    }
                    for(int k=1;k+8<=length;k++)if(m.rel.get(o+k)){int v=m.pointer(o+k);if(v>=0){skip=k;free-=4;h=mix(h,place(v,begin,end)+5);for(int j=k+4;j<k+8;j++)bytes[j]=0;}break;}
                    if(skip>=0){free-=4;for(int j=skip;j<skip+4;j++)bytes[j]=0;}
                    g=h;for(int k=0;k<length;k++){h=mix(h,bytes[k]&255);if((form.numbers>>k&1)==0)g=mix(g,bytes[k]&255);else if(k<skip||k>=skip+4)free--;}
                    if(!filler)weight+=free;
                }catch(UnknownInstructionException|InsufficientBytesException undecoded){h=g=mix(h,bytes[0]&255);}
                add(o,h,g);if(!filler)last=count;o+=length;
            }
            // Padding at the end is not part of the piece.
            count=last;while(refs>0&&owner[refs-1]>=count)refs--;
        }
        /**
         * Found with values of our own in place of those of the command. A value of the command can also stand in another
         * byte, and then the form would depend on which command of the program came first.
         */
        private Form form(InstructionPrototype prototype,DisassemblerContextImpl flow,Address address,byte[] example){
            int length=prototype.getLength(),rel=-1,disp=-1,numbers=0,free=0;String word;byte[] bytes=example.clone();
            // Different and positive, and never 1, 2, 4 or 8, the factors of an index register.
            for(int k=length-1;k>=1;k--){bytes[k]=(byte)(0x11+k*6);if(prototype.equals(parsed(bytes,flow,address)))free|=1<<k;else bytes[k]=example[k];}
            try{
                var instruction=new PseudoInstruction(address,prototype,new ByteMemBufferImpl(address,bytes,false),flow);word=prototype.getMnemonic(instruction);
                for(int op=0;op<prototype.getNumOperands();op++){
                    Object[] parts=prototype.getOpObjects(op,instruction);boolean register=false;for(Object part:parts)register|=part instanceof Register;
                    for(Object part:parts){
                        if(part instanceof Address a&&a.getAddressSpace()==space)rel=Math.max(rel,field(bytes,length,free,a.getOffset()-address.getOffset()-length));
                        else if(part instanceof Scalar s){
                            // LEA names its address as a number.
                            int near=field(bytes,length,free,s.getUnsignedValue()-address.getOffset()-length);if(near>=0){rel=Math.max(rel,near);continue;}
                            if(register)disp=Math.max(disp,field(bytes,length,free,s.getSignedValue()));
                            numbers|=number(bytes,length,free&~numbers,s.getUnsignedValue());
                        }
                    }
                }
            }catch(AddressOverflowException edge){word="";}
            return new Form(rel,disp,numbers,word.equals("NOP")||word.equals("INT3"));
        }
        private InstructionPrototype parsed(byte[] bytes,DisassemblerContextImpl flow,Address address){
            try{return language.parse(new ByteMemBufferImpl(address,bytes,false),flow,false);}catch(UnknownInstructionException|InsufficientBytesException other){return null;}
        }
        /** The bytes that hold a number, as bits; `free`: the bytes that can. */
        private static int number(byte[] bytes,int length,int free,long value){
            for(int size:new int[]{8,4,2,1})for(int k=length-size;k>=1;k--){
                int bits=(1<<size)-1<<k;if((bits&free)!=bits)continue;
                long low=0;for(int i=size-1;i>=0;i--)low=low<<8|bytes[k+i]&255;
                if(value==low)return bits;
            }
            return 0;
        }
        /** The 4-byte field that holds `value`, or -1. */
        private static int field(byte[] bytes,int length,int free,long value){
            for(int k=length-4;k>=1;k--)if((free>>k&15)==15&&((bytes[k]&255)|(bytes[k+1]&255)<<8|(bytes[k+2]&255)<<16|bytes[k+3]<<24)==value)return k;
            return -1;
        }
    }

    // ---------------------------------------------------------------- the pieces of one image

    static final class Side {
        final Image m;final Language language;final ConcurrentMap<InstructionPrototype,Form> forms=new ConcurrentHashMap<>();
        int n;int[] begin,end,weight,commands,first,target;
        /** The code without addresses. `colour`: also without numbers, then with the contents it names and with the code it calls, one level more each. */
        long[] code;long[][] colour;
        /** Per reference, as in Decoder; `unique`: from commands found once in the piece. */
        long[] content;final BitSet named=new BitSet(),unique=new BitSet();
        boolean[] function;
        /** Jump tables between the functions, named by the code of the functions. */
        final Set<Integer> tables=ConcurrentHashMap.newKeySet();
        Side(Image m,Language language){this.m=m;this.language=language;}
        record Part(int[] begin,int[] end,int[] weight,int[] commands,int[] refs,long[] code,long[] shape,int[] target,long[] content,BitSet named,BitSet unique,boolean[] function){}

        /** Disassembles pieces in chunks on several threads. */
        List<Part> decode(List<int[]> pieces,Set<Integer> known,ExecutorService pool)throws Exception {
            List<Future<Part>> work=new ArrayList<>();int step=400;
            for(int i=0;i<pieces.size();i+=step){
                int lo=i,hi=Math.min(i+step,pieces.size());
                work.add(pool.submit(()->{
                    var d=new Decoder(m,language,forms,known);int c=hi-lo,k=0,r=0;
                    int[] b=new int[c],e=new int[c],w=new int[c],q=new int[c],rs=new int[c],t=new int[1024];long[] h=new long[c],g=new long[c],v=new long[1024];boolean[] f=new boolean[c];BitSet named=new BitSet(),unique=new BitSet();
                    for(int j=lo;j<hi;j++){
                        int[] p=pieces.get(j);d.piece(p[0],p[1]);if(p[2]==1)for(int table:d.tables)if(table<p[0]||table>=p[1])tables.add(table);if(d.count==0)continue;
                        long x=d.count,y=x;for(int z=0;z<d.count;z++){x=mix(x,d.token[z]);y=mix(y,d.shape[z]);}
                        b[k]=p[0];e[k]=p[1];w[k]=d.weight;q[k]=d.count;rs[k]=d.refs;h[k]=x;g[k]=y;f[k]=p[2]==1;
                        if(r+d.refs>t.length){int size=Math.max(t.length*2,r+d.refs);t=Arrays.copyOf(t,size);v=Arrays.copyOf(v,size);}
                        System.arraycopy(d.target,0,t,r,d.refs);System.arraycopy(d.content,0,v,r,d.refs);boolean[] once=d.unique();for(int z=0;z<d.refs;z++){named.set(r+z,d.named[z]);unique.set(r+z,once[z]);}r+=d.refs;k++;
                    }
                    return new Part(Arrays.copyOf(b,k),Arrays.copyOf(e,k),Arrays.copyOf(w,k),Arrays.copyOf(q,k),Arrays.copyOf(rs,k),Arrays.copyOf(h,k),Arrays.copyOf(g,k),Arrays.copyOf(t,r),Arrays.copyOf(v,r),named,unique,Arrays.copyOf(f,k));
                }));
            }
            List<Part> out=new ArrayList<>();for(var f:work)out.add(f.get());return out;
        }
        void build(ExecutorService pool)throws Exception {
            List<int[]> functions=new ArrayList<>(),gaps=new ArrayList<>(),between=new ArrayList<>();
            int s=-1,at=0;
            for(int[] f:m.functions){
                int now=m.section(f[0]);
                if(now!=s){if(s>=0&&at<m.to[s])between.add(new int[]{at,m.to[s]});s=now;at=m.from[s];}
                if(f[0]>at)between.add(new int[]{at,f[0]});
                if(f[1]>at){functions.add(new int[]{Math.max(at,f[0]),f[1],1});at=f[1];}
            }
            if(s>=0&&at<m.to[s])between.add(new int[]{at,m.to[s]});
            var parts=decode(functions,Set.of(),pool);
            // Between them: small functions without unwind information. They begin where something points, or after padding.
            BitSet starts=new BitSet();starts.set(m.entry);for(int v:m.exports.keySet())if(v>0&&v<m.size)starts.set(v);
            for(Part p:parts)for(int t:p.target)starts.set(t);
            for(int o=m.rel.nextSetBit(0);o>=0;o=m.rel.nextSetBit(o+1)){int v=m.pointer(o);if(v>=0)starts.set(v);}
            for(int[] g:between){
                int o=g[0];
                for(int p=g[0];p<g[1];p++)if(p>o&&(starts.get(p)||(p&15)==0&&m.b[p-1]==(byte)0xcc&&m.b[p]!=(byte)0xcc)){gaps.add(new int[]{o,p,0});o=p;}
                gaps.add(new int[]{o,g[1],0});
            }
            var all=new ArrayList<Part>(parts);all.addAll(decode(gaps.stream().filter(g->!padding(g)).toList(),tables,pool));
            n=all.stream().mapToInt(p->p.begin.length).sum();int refs=all.stream().mapToInt(p->p.target.length).sum();
            long[] order=new long[n];int[][] where=new int[all.size()][];int k=0;
            for(int i=0;i<all.size();i++){Part p=all.get(i);where[i]=new int[p.begin.length+1];for(int j=0;j<p.begin.length;j++){where[i][j+1]=where[i][j]+p.refs[j];order[k++]=(long)p.begin[j]<<32|(long)i<<9|j;}}
            Arrays.sort(order);
            begin=new int[n];end=new int[n];weight=new int[n];commands=new int[n];first=new int[n+1];target=new int[refs];content=new long[refs];function=new boolean[n];code=new long[n];colour=new long[4][n];
            for(int i=0;i<n;i++){
                int pi=(int)(order[i]>>9&0x7fffff),j=(int)(order[i]&511);Part p=all.get(pi);
                begin[i]=p.begin[j];end[i]=p.end[j];weight[i]=p.weight[j];commands[i]=p.commands[j];function[i]=p.function[j];code[i]=p.code[j];colour[0][i]=p.shape[j];
                int from=where[pi][j],count=p.refs[j];System.arraycopy(p.target,from,target,first[i],count);System.arraycopy(p.content,from,content,first[i],count);
                for(int r=0;r<count;r++){named.set(first[i]+r,p.named.get(from+r));unique.set(first[i]+r,p.unique.get(from+r));}first[i+1]=first[i]+count;
            }
            for(int level=1;level<4;level++)for(int i=0;i<n;i++){
                long h=mix(colour[0][i],level);
                for(int r=first[i];r<first[i+1];r++){int p=content[r]==0?piece(target[r]):-1;h=mix(h,p<0?content[r]:mix(colour[level-1][p],target[r]-begin[p]));}
                colour[level][i]=h;
            }
        }
        private boolean padding(int[] g){for(int o=g[0];o<g[1];o++)if(m.b[o]!=(byte)0xcc&&m.b[o]!=(byte)0x90&&m.b[o]!=0)return false;return true;}
        /** The piece that holds `v`, or -1. */
        int piece(int v){int i=Arrays.binarySearch(begin,v);if(i<0)i=-i-2;return i>=0&&v<end[i]?i:-1;}
        int start(int v){return Arrays.binarySearch(begin,v);}
    }

    // ---------------------------------------------------------------- votes

    /** For each piece of one side: the pieces of the other side that references put in its place, with their number. */
    static final class Votes {
        final int[] best,count,total;final Map<Integer,Map<Integer,Integer>> split=new HashMap<>();
        Votes(int n){best=new int[n];Arrays.fill(best,-1);count=new int[n];total=new int[n];}
        void add(int a,int b,int k){
            total[a]+=k;
            if(best[a]<0)best[a]=b;
            if(best[a]==b&&!split.containsKey(a)){count[a]+=k;return;}
            var all=split.computeIfAbsent(a,x->new HashMap<>(Map.of(best[a],count[a])));
            int now=all.merge(b,k,Integer::sum);if(now>count[a]||b==best[a]){best[a]=b;count[a]=now;}
        }
        /** The partner nearly all references agree on, or -1. */
        int agreed(int a){return count[a]>0&&count[a]*5L>=total[a]*4L?best[a]:-1;}
    }

    // ---------------------------------------------------------------- pairing

    final Side o,n;final InsightVersionTracking.Progress monitor;final int threads=Math.max(1,Math.min(4,Runtime.getRuntime().availableProcessors()));
    /** Of every old piece: its new piece, how sure that is, what kind of pair; `back` is the other direction. */
    final int[] pair,back;final byte[] state,kind;final String[] why;
    /** All references of certain pairs, and those from places that are unique in their piece. */
    final Votes to,fro,strongTo,strongFro;
    /** Commands of pairs whose code changed: old place to new place. */
    final Map<Integer,Integer> placed=new HashMap<>();
    /** Per old piece with other code: how much of it is the same (0..1). */
    final Map<Integer,Double> likeness=new HashMap<>();
    /** How many pieces of a file have the shape of this one. */
    private final int[] alikeOld,alikeNew;
    Data data;

    InsightBuildMap(Image old,Image now,Language language,InsightVersionTracking.Progress monitor)throws Exception {
        this.monitor=monitor;o=new Side(old,language);n=new Side(now,language);
        var pool=Executors.newFixedThreadPool(threads,task->{Thread t=new Thread(task,"insight-map");t.setDaemon(true);return t;});
        try{o.build(pool);monitor.checkCancelled();n.build(pool);}finally{pool.shutdownNow();}
        pair=new int[o.n];Arrays.fill(pair,-1);back=new int[n.n];Arrays.fill(back,-1);state=new byte[o.n];kind=new byte[o.n];why=new String[o.n];
        to=new Votes(o.n);fro=new Votes(n.n);strongTo=new Votes(o.n);strongFro=new Votes(n.n);alikeOld=alike(o);alikeNew=alike(n);
        monitor.checkCancelled();
        exports();for(int level=3;level>0;level--)unique(level,20);
        unique(0,32);
        code();monitor.checkCancelled();
        data=new Data();data.run();code();monitor.checkCancelled();
        data=new Data();data.run();code();
        audit();data=new Data();data.run();
        rest();
    }
    private static int[] alike(Side s){
        var count=new HashMap<Long,Integer>();for(long c:s.colour[0])count.merge(c,1,Integer::sum);
        int[] out=new int[s.n];for(int i=0;i<s.n;i++)out[i]=count.get(s.colour[0][i]);return out;
    }
    private void code()throws Exception {
        for(int round=0;round<6;round++){
            monitor.checkCancelled();
            int now=follow();now+=between(false);now+=follow();now+=changed();if(now==0)break;
        }
    }
    /** Votes of a certain pair with the same commands: what it refers to belongs together. */
    private void vote(int a,int b){
        for(int r=o.first[a],q=n.first[b];r<o.first[a+1];r++,q++)vote(o.target[r],n.target[q],1,o.unique.get(r)&&n.unique.get(q));
    }
    private final ArrayDeque<Integer> open=new ArrayDeque<>();
    void vote(int x,int y,int k,boolean strong){
        int a=o.start(x);if(a<0)return;int b=n.start(y);if(b<0)return;
        to.add(a,b,k);fro.add(b,a,k);if(strong){strongTo.add(a,b,k);strongFro.add(b,a,k);}
        if(state[a]!=CERTAIN)open.add(a);
    }
    private void set(int a,int b,int sure,String reason){
        if(pair[a]>=0)back[pair[a]]=-1;if(back[b]>=0){pair[back[b]]=-1;state[back[b]]=NONE;}
        pair[a]=b;back[b]=a;state[a]=(byte)sure;why[a]=reason;kind[a]=o.code[a]==n.code[b]?SAME:CHANGED;
        if(sure==CERTAIN){if(shape(a,b))vote(a,b);else align(a,b,true);}
    }
    private boolean shape(int a,int b){return o.colour[0][a]==n.colour[0][b];}
    private boolean free(int a,int b){return state[a]!=CERTAIN&&(back[b]<0||state[back[b]]!=CERTAIN)&&!apart(a,b);}
    /** Both are exported, under other names. */
    private boolean apart(int a,int b){String x=o.m.exports.get(o.begin[a]),y=n.m.exports.get(n.begin[b]);return x!=null&&y!=null&&!x.equals(y);}
    private void exports(){
        var where=new HashMap<String,Integer>();n.m.exports.forEach((v,name)->where.put(name,v));
        o.m.exports.forEach((v,name)->{Integer w=where.get(name);if(w==null)return;int a=o.start(v),b=n.start(w);if(a>=0&&b>=0&&free(a,b))set(a,b,CERTAIN,"export");});
    }
    /** Whether what the same commands refer to speaks for the pair (above 0) or against it (below 0). */
    int agreement(int a,int b){
        int yes=0,no=0;
        for(int r=o.first[a],q=n.first[b];r<o.first[a+1];r++,q++){
            if(o.content[r]!=n.content[q]){if(o.named.get(r)||n.named.get(q))no+=2;else no++;}
            else if(o.named.get(r))yes+=2;
            else if(o.content[r]==0){int p=o.start(o.target[r]);if(p>=0&&state[p]==CERTAIN){if(pair[p]==n.start(n.target[q]))yes++;else no++;}}
        }
        // A long function may name another text or call another helper; a short one is nothing but its references.
        return no==0?yes:no<=yes&&o.weight[a]>=64?0:-no;
    }
    /** A shape (with the same contents and calls, by `level`) that exists exactly once in each file. */
    private void unique(int level,int least){
        var where=new HashMap<Long,int[]>();
        for(int i=0;i<o.n;i++)where.merge(o.colour[level][i],new int[]{i,-1},(x,y)->new int[]{-2,x[1]});
        for(int i=0;i<n.n;i++){var x=where.get(n.colour[level][i]);if(x!=null)x[1]=x[1]==-1?i:-2;}
        for(int[] x:where.values()){
            if(x[0]<0||x[1]<0||!free(x[0],x[1])||o.weight[x[0]]<least||agreement(x[0],x[1])<0)continue;
            set(x[0],x[1],CERTAIN,"unique");
        }
    }
    /** The same shape where the references of certain pairs agree; where others are alike only strong references count. */
    private int follow(){
        int made=0;
        for(Integer a;(a=open.poll())!=null;){
            int b=strongTo.agreed(a);boolean strong=b>=0&&strongFro.agreed(b)==a;
            if(!strong){b=to.agreed(a);if(b<0||fro.agreed(b)!=a||alikeOld[a]>1||alikeNew[b]>1)continue;}
            if(!free(a,b)||!shape(a,b)||agreement(a,b)<0)continue;
            set(a,b,CERTAIN,"references");made++;
        }
        return made;
    }
    /** Certain pairs that keep the order of both files (the longest such chain), with the ends of the files. */
    private List<int[]> chain(){
        int[] tail=new int[o.n+1],before=new int[o.n];int length=0;
        for(int i=0;i<o.n;i++){
            if(state[i]!=CERTAIN)continue;
            int lo=0,hi=length;while(lo<hi){int mid=(lo+hi)/2;if(pair[tail[mid]]<pair[i])lo=mid+1;else hi=mid;}
            before[i]=lo==0?-1:tail[lo-1];tail[lo]=i;if(lo==length)length++;
        }
        var out=new ArrayList<int[]>();out.add(new int[]{o.n,n.n});
        for(int i=length==0?-1:tail[length-1];i>=0;i=before[i])out.add(new int[]{i,pair[i]});
        out.add(new int[]{-1,-1});Collections.reverse(out);return out;
    }
    interface Gap{int fill(List<Integer> old,List<Integer> now)throws Exception;}
    private int gaps(Gap action)throws Exception {
        int made=0;var chain=chain();
        for(int c=1;c<chain.size();c++){
            int[] x=chain.get(c-1),y=chain.get(c);if(y[0]-x[0]<2||y[1]-x[1]<2)continue;
            List<Integer> old=new ArrayList<>(),now=new ArrayList<>();
            for(int i=x[0]+1;i<y[0];i++)if(state[i]!=CERTAIN)old.add(i);
            for(int i=x[1]+1;i<y[1];i++)if(back[i]<0||state[back[i]]!=CERTAIN)now.add(i);
            if(!old.isEmpty()&&!now.isEmpty())made+=action.fill(old,now);
        }
        return made;
    }
    /** The same code between the same neighbours. With `loose` what is left is paired in order, as tentative. */
    private int between(boolean loose)throws Exception {
        return gaps((old,now)->{
            int made=0;
            if(loose){
                for(boolean exact:new boolean[]{true,false}){
                    var queue=new HashMap<Long,ArrayDeque<Integer>>();for(int b:now)if(back[b]<0)queue.computeIfAbsent(exact?n.code[b]:n.colour[0][b],k->new ArrayDeque<>()).add(b);
                    for(int a:old){if(state[a]!=NONE)continue;var q=queue.get(exact?o.code[a]:o.colour[0][a]);if(q!=null&&!q.isEmpty()){set(a,q.poll(),TENTATIVE,"order");made++;}}
                }
                return made;
            }
            // Nothing came or went here: every piece is where it was.
            boolean equal=old.size()==now.size();for(int i=0;equal&&i<old.size();i++)equal=o.code[old.get(i)]==n.code[now.get(i)];
            if(equal){for(int i=0;i<old.size();i++)made+=neighbour(old.get(i),now.get(i));return made;}
            var count=new HashMap<Long,int[]>();
            for(int a:old)count.computeIfAbsent(o.colour[0][a],k->new int[3])[0]++;
            for(int b:now){var x=count.get(n.colour[0][b]);if(x!=null){x[1]++;x[2]=b;}}
            for(int a:old){var x=count.get(o.colour[0][a]);if(x[0]==1&&x[1]==1&&o.weight[a]>=16)made+=neighbour(a,x[2]);}
            return made;
        });
    }
    private int neighbour(int a,int b){if(!free(a,b)||agreement(a,b)<0||!uncontradicted(a,b))return 0;set(a,b,CERTAIN,"neighbours");return 1;}
    /** No reference puts another piece in this place. */
    private boolean uncontradicted(int a,int b){return (to.total[a]==0||to.agreed(a)==b)&&(fro.total[b]==0||fro.agreed(b)==a);}

    // ---------------------------------------------------------------- changed code

    /** `token` of a command that names a text or an import has it, so that repeated commands are told apart. */
    record Tokens(int count,int[] at,long[] token,int refs,int[] target,int[] owner,long[] content,boolean[] named,boolean[] unique){}
    private final Decoder[] readers=new Decoder[4];
    /** Disassembling is the slow part, and changed functions are compared many times. Takes about a tenth of the heap. */
    private final LinkedHashMap<Integer,Tokens> cache=new LinkedHashMap<>(64,0.75f,true);private final long room=Runtime.getRuntime().maxMemory()/200;private long cached;
    private Tokens tokens(boolean old,int i){
        Tokens have=cache.get(old?i:~i);if(have!=null)return have;
        Side s=old?o:n;int reader=(old?0:1)+(s.function[i]?0:2);Decoder d=readers[reader];if(d==null)readers[reader]=d=new Decoder(s.m,s.language,s.forms,s.function[i]?Set.of():s.tables);
        d.piece(s.begin[i],s.end[i]);
        boolean[] unique=d.unique();long[] token=Arrays.copyOf(d.token,d.count);for(int r=0;r<d.refs;r++)if(d.named[r])token[d.owner[r]]=mix(token[d.owner[r]],d.content[r]);
        var made=new Tokens(d.count,Arrays.copyOf(d.at,d.count),token,d.refs,Arrays.copyOf(d.target,d.refs),Arrays.copyOf(d.owner,d.refs),Arrays.copyOf(d.content,d.refs),Arrays.copyOf(d.named,d.refs),unique);
        cache.put(old?i:~i,made);cached+=made.count;
        for(var eldest=cache.values().iterator();cached>room&&cache.size()>2;){cached-=eldest.next().count;eldest.remove();}
        return made;
    }
    /** For every command of `x` the same command of `y` in the same order, or -1. */
    static int[] match(long[] x,long[] y){
        int[] out=new int[x.length];Arrays.fill(out,-1);match(x,0,x.length,y,0,y.length,out);return out;
    }
    private static void match(long[] x,int x0,int x1,long[] y,int y0,int y1,int[] out){
        while(x0<x1&&y0<y1&&x[x0]==y[y0])out[x0++]=y0++;
        while(x0<x1&&y0<y1&&x[x1-1]==y[y1-1])out[--x1]=--y1;
        int w=x1-x0,h=y1-y0;if(w==0||h==0)return;
        if((long)w*h<=1_000_000){
            // The longest common part, exactly.
            short[][] best=new short[w+1][h+1];
            for(int i=w-1;i>=0;i--)for(int j=h-1;j>=0;j--)best[i][j]=x[x0+i]==y[y0+j]?(short)(best[i+1][j+1]+1):(short)Math.max(best[i+1][j],best[i][j+1]);
            for(int i=0,j=0;i<w&&j<h;)if(x[x0+i]==y[y0+j]){out[x0+i++]=y0+j++;}else if(best[i+1][j]>=best[i][j+1])i++;else j++;
            return;
        }
        // Too long: cut at four commands in a row that exist once on both sides and keep the order.
        var at=new HashMap<Long,int[]>();
        for(int i=x0;i+4<=x1;i++)at.merge(four(x,i),new int[]{i,-1},(p,q)->new int[]{-2,-1});
        for(int j=y0;j+4<=y1;j++){var p=at.get(four(y,j));if(p!=null)p[1]=p[1]==-1?j:-2;}
        var one=new ArrayList<int[]>();for(int[] p:at.values())if(p[0]>=0&&p[1]>=0)one.add(p);
        one.sort(Comparator.comparingInt(p->p[0]));
        int[] tail=new int[one.size()],before=new int[one.size()];int length=0;
        for(int i=0;i<one.size();i++){int lo=0,hi=length;while(lo<hi){int mid=(lo+hi)/2;if(one.get(tail[mid])[1]<one.get(i)[1])lo=mid+1;else hi=mid;}before[i]=lo==0?-1:tail[lo-1];tail[lo]=i;if(lo==length)length++;}
        if(length==0)return;
        int[] keep=new int[length];for(int i=tail[length-1],k=length;k>0;i=before[i])keep[--k]=i;
        int a=x0,b=y0;
        for(int k:keep){int i=one.get(k)[0],j=one.get(k)[1];if(i<a||j<b)continue;match(x,a,i,y,b,j,out);while(i<x1&&j<y1&&x[i]==y[j])out[i++]=j++;a=i;b=j;}
        if((long)(x1-a)*(y1-b)<=1_000_000)match(x,a,x1,y,b,y1,out);
    }
    private static long four(long[] x,int i){return mix(mix(mix(x[i],x[i+1]),x[i+2]),x[i+3]);}
    private final Map<Long,Double> alike=new HashMap<>();
    private double like(int a,int b){
        Double known=alike.get((long)a<<32|b);if(known!=null)return known;
        var x=tokens(true,a);var y=tokens(false,b);int same=0;for(int j:match(x.token,y.token))if(j>=0)same++;
        double like=2.0*same/(x.count+y.count);alike.put((long)a<<32|b,like);return like;
    }
    /** What the common commands of a changed pair refer to. */
    private void align(int a,int b,boolean vote){
        var x=tokens(true,a);var y=tokens(false,b);int[] m=match(x.token,y.token);int same=0;
        int[] first=new int[y.count+1];for(int r=0;r<y.refs;r++)first[y.owner[r]+1]++;for(int i=0;i<y.count;i++)first[i+1]+=first[i];
        for(int i=0,r=0;i<x.count;i++){
            int from=r;while(r<x.refs&&x.owner[r]==i)r++;if(m[i]<0)continue;same++;
            if(vote)for(int k=from;k<r;k++){int q=first[m[i]]+k-from;vote(x.target[k],y.target[q],1,x.unique[k]&&y.unique[q]);}
        }
        likeness.put(a,2.0*same/(x.count+y.count));
    }
    private final Set<Long> refused=new HashSet<>();
    /** Pairs whose code changed: named by the callers, or the only similar piece between the same neighbours. */
    private int changed()throws Exception {
        int made=0;
        for(int a=0;a<o.n;a++){
            int b=strongTo.agreed(a);if(b<0||strongFro.agreed(b)!=a||!free(a,b)||shape(a,b)||size(a,b)<0.3||!refused.add((long)a<<32|b))continue;
            double like=like(a,b);int few=Math.min(o.commands[a],n.commands[b]);
            if(like>=0.6&&few>=8||like>=0.75&&strongTo.count[a]>1){set(a,b,CERTAIN,"references");made++;}
        }
        return made+gaps((old,now)->{
            int got=0;if((long)old.size()*now.size()>4000)return 0;
            double[][] like=new double[old.size()][now.size()];
            for(int i=0;i<old.size();i++)for(int j=0;j<now.size();j++){int a=old.get(i),b=now.get(j);if(size(a,b)>=0.5&&o.function[a]==n.function[b]&&uncontradicted(a,b))like[i][j]=like(a,b);}
            for(int i=0;i<old.size();i++){
                int a=old.get(i),j=0;for(int k=1;k<now.size();k++)if(like[i][k]>like[i][j])j=k;
                int b=now.get(j);double best=like[i][j],next=0;if(best<0.6||!free(a,b))continue;
                for(int k=0;k<now.size();k++)if(k!=j)next=Math.max(next,like[i][k]);for(int k=0;k<old.size();k++)if(k!=i)next=Math.max(next,like[k][j]);
                int few=Math.min(o.commands[a],n.commands[b]);
                if(few>=20&&best-next>=0.2&&(best>=0.8||old.size()==1&&now.size()==1)){set(a,b,CERTAIN,"neighbours");got++;}
            }
            return got;
        });
    }
    private double size(int a,int b){double x=o.commands[a],y=n.commands[b];return Math.min(x,y)/Math.max(x,y);}
    /** A pair that most references contradict in the end is not certain. */
    private void audit(){
        for(int a=0;a<o.n;a++)if(state[a]==CERTAIN){
            int b=pair[a];boolean strong=strongTo.total[a]>0;Votes x=strong?strongTo:to,y=strong?strongFro:fro;
            if(x.total[a]>0&&x.best[a]!=b&&x.count[a]*2>x.total[a]||y.total[b]>0&&y.best[b]!=a&&y.count[b]*2>y.total[b]){state[a]=TENTATIVE;why[a]="contradicted";}
        }
    }
    /** What is left: tentative pairs for the report, then the kind of every pair and the places in changed code. */
    private void rest()throws Exception {
        between(true);
        for(int a=0;a<o.n;a++){int b=to.best[a];if(pair[a]<0&&b>=0&&back[b]<0&&size(a,b)>=0.3&&like(a,b)>=0.3)set(a,b,TENTATIVE,"references");}
        gaps((old,now)->{
            old.removeIf(a->pair[a]>=0);now.removeIf(b->back[b]>=0);if((long)old.size()*now.size()>4000)return 0;
            for(int a:old){int b=-1;double best=0.4;for(int c:now)if(back[c]<0&&size(a,c)>=0.5){double x=like(a,c);if(x>best){best=x;b=c;}}if(b>=0)set(a,b,TENTATIVE,"similar");}
            return 0;
        });
        for(int a=0;a<o.n;a++){
            int b=pair[a];if(b<0||kind[a]==SAME)continue;if(shape(a,b)){kind[a]=NUMBERS;likeness.put(a,1.0);continue;}
            var x=tokens(true,a);var y=tokens(false,b);align(a,b,false);
            boolean numbers=x.count==y.count&&o.end[a]-o.begin[a]==n.end[b]-n.begin[b];
            for(int i=0;numbers&&i<x.count;i++)numbers=x.at[i]-o.begin[a]==y.at[i]-n.begin[b];
            if(numbers&&likeness.get(a)>=0.5){kind[a]=NUMBERS;continue;}
            int[] m=match(x.token,y.token);for(int i=0;i<x.count;i++)if(m[i]>=0)placed.put(x.at[i],y.at[m[i]]);
        }
    }

    // ---------------------------------------------------------------- data

    /**
     * Partners of data addresses. Points come from the code of certain pairs, from pointers in paired data, and from what
     * exists once in each file (texts, classes, runs of function pointers). From every point equal contents are followed
     * in both directions. What lies between two points of the same distance is filled last, and is not certain.
     */
    final class Data {
        final Image x=o.m,y=n.m;final int lo=low(x),hi=high(x),nlo=low(y),nhi=high(y);
        final int[] map=new int[Math.max(0,hi-lo)],inverse=new int[Math.max(0,nhi-nlo)],match=new int[x.from.length];
        final BitSet sure=new BitSet();
        static int low(Image m){int v=Integer.MAX_VALUE;for(int i=0;i<m.from.length;i++)if(!m.exec[i]&&!m.skip[i])v=Math.min(v,m.from[i]);return v==Integer.MAX_VALUE?0:v;}
        static int high(Image m){int v=0;for(int i=0;i<m.from.length;i++)if(!m.exec[i]&&!m.skip[i])v=Math.max(v,m.to[i]);return v;}
        /** old << 32 | new, and its weight; `strong` ones come from a certain place. */
        HashMap<Long,Integer> points=new HashMap<>(),found=new HashMap<>();final Set<Long> strong=new HashSet<>();
        Data(){
            for(int i=0;i<x.from.length;i++){match[i]=-1;if(x.exec[i]||x.skip[i])continue;int nth=0;for(int j=0;j<i;j++)if(x.name[j].equals(x.name[i]))nth++;for(int j=0;j<y.from.length;j++)if(y.name[j].equals(x.name[i])&&nth--==0)match[i]=j;}
        }
        boolean same(int a,int b){int s=x.section(a);return s>=0&&match[s]>=0&&match[s]==y.section(b);}
        void point(int a,int b,int weight,boolean certain){if(!same(a,b))return;long key=(long)a<<32|b;points.merge(key,weight,Integer::sum);if(certain)strong.add(key);}
        int at(int a){return a>=lo&&a<hi?map[a-lo]:0;}
        boolean clear(int a,int b,int length){for(int i=0;i<length;i++){int p=map[a-lo+i],q=inverse[b-nlo+i];if(p!=0&&p!=b+i||q!=0&&q!=a+i)return false;}return true;}
        void put(int a,int b,int length,boolean certain){for(int i=0;i<length;i++){map[a-lo+i]=b+i;inverse[b-nlo+i]=a+i;}if(certain)sure.set(a-lo,a-lo+length);}
        int code(int v){int p=o.piece(v);return p<0||state[p]!=CERTAIN||!shape(p,pair[p])&&v!=o.begin[p]?-1:n.begin[pair[p]]+v-o.begin[p];}
        /** Bytes of one equal step, 0 where the files differ. */
        int step(int a,int b){
            int s=x.section(a);if(s<0||match[s]<0||match[s]!=y.section(b)||a+8>x.to[s]||b+8>y.to[match[s]])return 0;
            int p=x.pointer(a),q=y.pointer(b);if(p>=0!=q>=0)return 0;
            if(p>=0){
                if(x.code(p)){if(!y.code(q))return 0;int c=code(p);return c<0||c==q?8:0;}
                if(x.data(p)){if(!same(p,q))return 0;int c=at(p);return c==0||c==q?8:0;}
                return 8;
            }
            for(int i=1;i<4;i++)if(x.rel.get(a+i)||y.rel.get(b+i))return 0;
            int u=x.i4(a),v=y.i4(b);if(u==v)return 4;
            // Offsets from the image base in descriptions made by the compiler.
            if(u<0x1000||v<0x1000)return 0;
            if(x.data(u))return same(u,v)&&(u&3)==(v&3)&&(at(u)==v||at(u)==0&&inverse[v-nlo]==0&&Math.abs(u-v)<0x8000)?4:0;
            return x.code(u)&&code(u)==v?4:0;
        }
        void targets(int a,int b,int step){
            int u,v,weight;
            if(step==8){u=x.pointer(a);v=y.pointer(b);weight=4;if(u<0)return;}else{u=x.i4(a);v=y.i4(b);weight=1;if(u==v||u<0x1000||v<0x1000)return;}
            if(x.data(u)&&same(u,v))found.merge((long)u<<32|v,weight,Integer::sum);
        }

        void run()throws Exception {
            seeds();var base=new HashMap<>(points);int last=-1;
            for(int round=0;round<8;round++){
                monitor.checkCancelled();
                // Every old address takes the new one with the most weight, every new address only one old one.
                var best=new HashMap<Integer,long[]>();
                for(var e:points.entrySet()){int a=(int)(e.getKey()>>32),b=(int)(long)e.getKey();long w=e.getValue();long[] p=best.get(a);if(p==null)best.put(a,new long[]{b,w,w});else{p[2]+=w;if(w>p[1]||w==p[1]&&b<p[0]){p[0]=b;p[1]=w;}}}
                var order=new ArrayList<>(best.entrySet());order.sort((p,q)->p.getValue()[1]!=q.getValue()[1]?Long.compare(q.getValue()[1],p.getValue()[1]):Integer.compare(p.getKey(),q.getKey()));
                Arrays.fill(map,0);Arrays.fill(inverse,0);sure.clear();var kept=new ArrayList<int[]>();
                for(var e:order){int a=e.getKey(),b=(int)e.getValue()[0];if(!clear(a,b,1))continue;boolean certain=strong.contains((long)a<<32|b)&&e.getValue()[1]*3>=e.getValue()[2]*2;put(a,b,1,certain);kept.add(new int[]{a,b,certain?1:0});}
                kept.sort(Comparator.comparingInt(p->p[0]));
                found=new HashMap<>();
                for(int[] p:kept)fill(p[0],p[1],true,p[2]==1);for(int i=kept.size()-1;i>=0;i--)fill(kept.get(i)[0],kept.get(i)[1],false,kept.get(i)[2]==1);
                int now=0;for(int v:map)if(v!=0)now++;
                var next=new HashMap<>(base);found.forEach((k,w)->next.merge(k,w,Integer::sum));
                boolean settled=next.keySet().equals(points.keySet())||now==last;points=next;last=now;if(settled)break;
            }
            holes();tables();
        }
        /**
         * Pointers to functions in paired tables vote. With full weight only between places that are certain (a named table,
         * two functions that are a certain pair) or where both tables end, and only when most functions there look the same.
         */
        private void tables(){
            var run=new ArrayList<int[]>();boolean anchored=false;
            for(int s=0;s<x.from.length;s++){
                if(match[s]<0)continue;
                for(int p=x.from[s]+7&~7;p+8<=x.to[s];p+=8){
                    int q=at(p),u=q==0?-1:x.pointer(p),v=u<0||!x.code(u)?-1:y.pointer(q);
                    if(v<0||!y.code(v)){run.clear();anchored=false;continue;}
                    int a=o.start(u),b=n.start(v);boolean known=a>=0&&state[a]==CERTAIN&&pair[a]==b;
                    boolean anchor=known||strong.contains((long)p<<32|q);
                    if(anchor&&!known){if(anchored)strongly(run);run.clear();anchored=true;}
                    if(!run.isEmpty()&&at(p-8)!=q-8){run.clear();anchored=anchor;}
                    run.add(new int[]{u,v,a>=0&&b>=0&&shape(a,b)?1:0});vote(u,v,1,false);
                    if(known){strongly(run);run.clear();run.add(new int[]{u,v,1});anchored=true;}
                    int e=p+8<x.to[s]?x.pointer(p+8):-1,f=q+8<y.to[match[s]]?y.pointer(q+8):-1;
                    if(e<0||!x.code(e)){if(anchored&&(f<0||!y.code(f)))strongly(run);run.clear();anchored=false;}
                }
            }
        }
        private void strongly(List<int[]> run){int like=0;for(int[] f:run)like+=f[2];if(like*3>=run.size()*2)for(int[] f:run)vote(f[0],f[1],1,true);}
        private void seeds(){
            for(int i=0;i<x.from.length;i++)if(match[i]>=0)point(x.from[i],y.from[match[i]],1,false);
            var unwind=new HashMap<Integer,Integer>();for(int[] f:y.functions)unwind.put(f[0],f[2]);
            for(int[] f:x.functions){int c=code(f[0]);Integer u=c<0?null:unwind.get(c);if(u!=null&&x.data(f[2]))point(f[2],u,2000,true);}
            for(int a=0;a<o.n;a++){
                if(state[a]!=CERTAIN)continue;int b=pair[a];
                if(shape(a,b))for(int r=o.first[a],q=n.first[b];r<o.first[a+1];r++,q++)point(o.target[r],n.target[q],1000,o.unique.get(r)&&n.unique.get(q)||o.named.get(r)&&o.content[r]==n.content[q]);
                else{
                    var p=tokens(true,a);var q=tokens(false,b);int[] m=InsightBuildMap.match(p.token,q.token);int[] first=new int[q.count+1];for(int r=0;r<q.refs;r++)first[q.owner[r]+1]++;for(int i=0;i<q.count;i++)first[i+1]+=first[i];
                    for(int r=0,from=0;r<p.refs;r++){if(r>0&&p.owner[r]!=p.owner[r-1])from=r;int j=m[p.owner[r]];if(j>=0){int k=first[j]+r-from;point(p.target[r],q.target[k],1000,p.unique[r]&&q.unique[k]||p.named[r]);}}
                }
            }
            var ta=texts(x);var tb=texts(y);ta.forEach((k,v)->{Integer w=tb.get(k);if(v>0&&w!=null&&w>0)point(v,w,2000,true);});
            x.importPlaces.forEach((name,u)->{int[] v=y.importPlaces.get(name);if(v!=null)for(int i=0;i<3;i++)if(u[i]>0&&v[i]>0)point(u[i],v[i],3000,true);});
            var ca=classes(x);var cb=classes(y);ca.forEach((k,v)->{
                int[] w=cb.get(k);if(w==null||v[0]<=0||w[0]<=0)return;
                for(int i=0;i<3;i++)if(v[i]>0&&w[i]>0){point(v[i],w[i],3000,true);if(i==2)point(v[i]-8,w[i]-8,3000,true);}
                // The locator names the hierarchy, that an array of its base classes, and those their types.
                int h=x.i4(v[1]+16),g=y.i4(w[1]+16);if(!same(h,g))return;point(h,g,3000,true);
                int count=x.i4(h+8),a=x.i4(h+12),b=y.i4(g+12);if(count!=y.i4(g+8)||count>1000||!same(a,b))return;point(a,b,3000,true);
                for(int i=0;i<count;i++){int p=x.i4(a+i*4),q=y.i4(b+i*4);if(same(p,q)&&x.data(x.i4(p))&&y.data(y.i4(q))&&x.text(x.i4(p)+16).equals(y.text(y.i4(q)+16)))point(p,q,3000,true);}
            });
            var ra=runs(x,true);var rb=runs(y,false);ra.forEach((k,v)->{Integer w=rb.get(k);if(v>0&&w!=null&&w>0)for(int i=0;i<32;i+=8)point(v+i,w+i,300,true);});
        }
        /** Texts that exist once: contents to place, -1 for more than one. */
        private HashMap<String,Integer> texts(Image m){
            var out=new HashMap<String,Integer>();
            for(int s=0;s<m.from.length;s++){if(m.exec[s]||m.skip[s])continue;for(int p=m.from[s];p<m.to[s];){int length=Image.letter(m.b[p])?m.string(p):0;if(length<6){p++;continue;}out.merge(new String(m.b,p,length,StandardCharsets.ISO_8859_1),p,(a,b)->-1);p+=length+1;}}
            return out;
        }
        /** Classes by name and offset: type descriptor, object locator, table of functions (Microsoft run-time type information). */
        private HashMap<String,int[]> classes(Image m){
            var out=new HashMap<String,int[]>();var tables=new HashMap<Integer,Integer>();
            for(int p=m.rel.nextSetBit(0);p>=0;p=m.rel.nextSetBit(p+1)){int v=m.pointer(p);if(v>=0&&m.data(p)&&m.data(v))tables.merge(v,p+8,(a,b)->-1);}
            for(int s=0;s<m.from.length;s++){
                if(m.exec[s]||m.skip[s]||m.write[s])continue;
                for(int p=m.from[s]+3&~3;p+24<=m.to[s];p+=4){
                    if(m.i4(p)!=1||m.i4(p+20)!=p)continue;int type=m.i4(p+12);if(type<=0||!m.data(type)||m.b[type+16]!='.')continue;
                    out.merge(m.text(type+16)+"|"+m.i4(p+4)+"|"+m.i4(p+8),new int[]{type,p,tables.getOrDefault(p,-1)},(a,b)->new int[]{-1,-1,-1});
                }
            }
            return out;
        }
        /** Four slots side by side with at least two different functions, that exist once: what they point to, to the place. */
        private HashMap<Long,Integer> runs(Image m,boolean old){
            var out=new HashMap<Long,Integer>();
            for(int s=0;s<m.from.length;s++){
                if(m.exec[s]||m.skip[s])continue;
                for(int p=m.from[s]+7&~7;p+32<=m.to[s];p+=8){
                    long h=1;int count=0,first=0;boolean differ=false,good=true;
                    for(int i=0;i<32&&good;i+=8){
                        int v=m.pointer(p+i);if(v<0){h=mix(h,m.i8(p+i));continue;}
                        if(!m.code(v)){h=mix(h,77);continue;}
                        if(old){v=code(v);if(v<0){good=false;break;}}
                        if(count++==0)first=v;else differ|=first!=v;h=mix(h,v);
                    }
                    if(good&&count>=2&&differ)out.merge(h,p,(a,b)->-1);
                }
            }
            return out;
        }
        /** Follows equal contents from a point. A long run of zeros tells nothing. */
        private void fill(int a,int b,boolean forward,boolean certain){
            if(((a^b)&3)!=0){
                if(forward)for(int i=0;a+i<hi-1&&b+i<nhi-1&&x.b[a+i]==y.b[b+i]&&x.b[a+i]!=0&&same(a+i,b+i)&&(i==0||map[a+i-lo]==0)&&clear(a+i,b+i,1)&&!x.rel.get(a+i);i++)put(a+i,b+i,1,certain);
                return;
            }
            int zeros=0;
            if(forward){
                int p=a,q=b;
                for(;(p&3)!=0;p++,q++){if(x.b[p]!=y.b[q]||!clear(p,q,1))return;put(p,q,1,certain&&x.b[p]!=0);}
                while(p+8<=hi&&q+8<=nhi){
                    int s=step(p,q);if(s==0||p>a&&map[p-lo]!=0||!clear(p,q,s))return;
                    boolean zero=s==4&&x.i4(p)==0;zeros=zero?zeros+4:0;if(zeros>0x80)return;
                    put(p,q,s,certain&&!zero&&known(p,q));targets(p,q,s);p+=s;q+=s;
                }
                return;
            }
            int p=a&~3,q=b&~3;if(q<nlo||p<lo)return;
            if(p!=a){for(int i=0;i<a-p;i++)if(x.b[p+i]!=y.b[q+i])return;if(!clear(p,q,a-p))return;put(p,q,a-p,false);}
            while(p-8>=lo&&q-8>=nlo){
                int s=x.pointer(p-8)>=0?8:4;p-=s;q-=s;if(map[p-lo]!=0||map[p-lo+s-1]!=0||step(p,q)!=s||!clear(p,q,s))return;
                boolean zero=s==4&&x.i4(p)==0;zeros=zero?zeros+4:0;if(zeros>0x80)return;
                put(p,q,s,certain&&!zero&&known(p,q));targets(p,q,s);
            }
        }
        /** Not a pointer, or one whose target is known to be paired. */
        private boolean known(int p,int q){int u=x.pointer(p);return u<0||(x.code(u)?code(u):x.data(u)?at(u):-1)==y.pointer(q);}
        /** Between two points that moved by the same distance. */
        private void holes(){
            int last=-1;
            for(int i=0;i<map.length;i++){
                if(map[i]==0)continue;
                if(last>=0&&i-last>1&&map[i]-i==map[last]-last&&x.section(lo+i)==x.section(lo+last))for(int j=last+1;j<i;j++){int v=map[last]+j-last;if(inverse[v-nlo]==0){map[j]=v;inverse[v-nlo]=lo+j;}}
                last=i;
            }
        }
    }

    // ---------------------------------------------------------------- answers

    /** The finished map. It keeps no votes and no disassembly, so that the copy has the memory. */
    Places places(){return new Places(this);}
    static final class Places {
        final Image old,now;
        /** Pieces of the old code in order: begin, end, new begin (-1), and the length of the new piece. */
        final int[] begin,end,to,length;final byte[] state,kind;final boolean[] function;final float[] like;final String[] why;
        /** Pieces of the new code without a certain partner of the same commands: they are to be analyzed. */
        final List<int[]> fresh=new ArrayList<>();final int count;
        private final Map<Integer,Integer> placed;
        /** Data: stretches of old addresses that moved by the same distance, equally certain. */
        final int[] from,until,shift;final boolean[] sure;
        private Places(InsightBuildMap m){
            old=m.o.m;now=m.n.m;begin=m.o.begin;end=m.o.end;state=m.state;kind=m.kind;function=m.o.function;why=m.why;placed=m.placed;count=m.n.n;
            to=new int[begin.length];length=new int[begin.length];like=new float[begin.length];
            for(int i=0;i<begin.length;i++){int q=m.pair[i];to[i]=q<0?-1:m.n.begin[q];length[i]=q<0?0:m.n.end[q]-m.n.begin[q];like[i]=q<0?0:kind[i]==SAME?1:m.likeness.getOrDefault(i,0.0).floatValue();}
            for(int i=0;i<m.n.n;i++){int p=m.back[i];if(p<0||state[p]!=CERTAIN||kind[p]==CHANGED)fresh.add(new int[]{m.n.begin[i],m.n.end[i],m.n.function[i]?1:0,p<0?-1:begin[p]});}
            int[] f=new int[1024],u=new int[1024],s=new int[1024];var certain=new BitSet();int k=0;var d=m.data;
            for(int i=0;i<d.map.length;){
                if(d.map[i]==0){i++;continue;}
                int j=i,by=d.map[i]-d.lo-i;boolean good=d.sure.get(i);while(j<d.map.length&&d.map[j]!=0&&d.map[j]-d.lo-j==by&&d.sure.get(j)==good)j++;
                if(k==f.length){f=Arrays.copyOf(f,k*2);u=Arrays.copyOf(u,k*2);s=Arrays.copyOf(s,k*2);}
                f[k]=d.lo+i;u[k]=d.lo+j;s[k]=by;certain.set(k++,good);i=j;
            }
            from=Arrays.copyOf(f,k);until=Arrays.copyOf(u,k);shift=Arrays.copyOf(s,k);sure=new boolean[k];for(int i=0;i<k;i++)sure[i]=certain.get(i);
        }
        private static int find(int[] from,int[] until,int v){int i=Arrays.binarySearch(from,v);if(i<0)i=-i-2;return i>=0&&v<until[i]?i:-1;}
        /** The piece of the old code that holds `v`, or -1. */
        int piece(int v){return find(begin,end,v);}
        /** Whether the commands of a piece were taken over as they are. */
        boolean copied(int p){return p>=0&&state[p]==CERTAIN&&kind[p]!=CHANGED;}
        /** The new place of an old address, or -1. In changed code only the commands that stayed have one. */
        int place(int v){
            int p=piece(v);if(p>=0)return to[p]<0?-1:kind[p]!=CHANGED||v==begin[p]?to[p]+v-begin[p]:placed.getOrDefault(v,-1);
            int d=find(from,until,v);return d<0?-1:v+shift[d];
        }
        /** Whether a name may go from this old address to its new place. */
        boolean certain(int v){int p=piece(v);if(p>=0)return state[p]==CERTAIN;int d=find(from,until,v);return d>=0&&sure[d];}
        /** Tab-separated: code pieces, then stretches of data. Addresses are absolute. */
        void write(java.nio.file.Path file,java.util.function.IntFunction<String> name)throws java.io.IOException {
            try(var w=java.nio.file.Files.newBufferedWriter(file)){
                w.write("#code\told_begin\told_end\tnew_begin\tnew_end\tstate\tkind\tlikeness\tevidence\tname\n");
                for(int i=0;i<begin.length;i++){
                    String known=name.apply(begin[i]);
                    w.write("code\t%x\t%x\t%s\t%s\t%s\t%s\t%.2f\t%s\t%s\n".formatted(old.base+begin[i],old.base+end[i],to[i]<0?"-":Long.toHexString(now.base+to[i]),to[i]<0?"-":Long.toHexString(now.base+to[i]+length[i]),
                        to[i]<0?"missing":state[i]==CERTAIN?"certain":"tentative",to[i]<0?"-":kind[i]==SAME?"same":kind[i]==NUMBERS?"numbers":"changed",like[i],to[i]<0?"-":why[i],known==null?"":known));
                }
                w.write("#data\told_begin\told_end\tnew_begin\tstate\n");
                for(int i=0;i<from.length;i++)w.write("data\t%x\t%x\t%x\t%s\n".formatted(old.base+from[i],old.base+until[i],now.base+from[i]+shift[i],sure[i]?"certain":"tentative"));
            }
        }
    }
}

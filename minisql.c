
// minisql.c - a small real SQL engine in one C file
// Build: zig cc minisql.c -o minisql.exe -O2
// SQL is the language you speak TO it. C is the language it is built WITH,
// exactly like SQLite, MySQL and PostgreSQL are built in C/C++.
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <ctype.h>
#include <time.h>
static FILE *db_out;
#define printf(...) fprintf(db_out, __VA_ARGS__)
#define puts(x) fprintf(db_out, "%s\n", x)
#ifdef _WIN32
#include <winsock2.h>
#include <windows.h>
#include <io.h>
#include <fcntl.h>
typedef SOCKET sock_t;
#define sock_close closesocket
#else
#include <sys/socket.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <unistd.h>
#include <pthread.h>

/* ============================================================
   minisql.c - a complete distributed SQL database in one file
   ------------------------------------------------------------
   HOW TO READ THIS FILE (top to bottom = bottom layer to top)
   LAYER 1  CRYPTO      SHA256/HMAC/PBKDF2/AES. Passwords are
                        hashed, never stored, never reversible.
   LAYER 2  STORAGE     Pages on disk, page cache, B-tree index,
                        WAL written BEFORE applying any change,
                        snapshot for BEGIN/ROLLBACK transactions.
   LAYER 3  SQL ENGINE  Parser + executor: CREATE/INSERT/SELECT/
                        UPDATE/DELETE/JOIN/GROUP BY/INDEX/VACUUM.
   LAYER 4  USERS       Admin creates id+password, id permanent,
                        PASSWD/TOTP, accounts synced with version
                        numbers and tombstones for deletions.
   LAYER 5  CLUSTER     Sharding by first column, one replica per
                        shard, Raft-style majority election,
                        peer messages signed with a shared secret,
                        oplog with LSN for catch-up replication.
   LAYER 6  NETWORK     TCP server, one thread per client, text
                        protocol: AUTH line, SQL lines, END reply.
                        Any language with a socket can connect.
   DESIGN RULES
   - No external libraries. One file, compiles anywhere with cc.
   - Simple and correct beats fast and clever: one global lock
     serializes requests. It is the known bottleneck, chosen
     on purpose so transactions and elections stay correct.
   - Every fix lives in its layer; layers talk through small
     functions, so one layer can change without rewriting all.
   ============================================================ */
typedef int sock_t;
#define sock_close close
#define INVALID_SOCKET (-1)
#endif

#define MAX_TABLES 16
#define MAX_COLS 16
#define MAX_ROWS 10000000
#define MAX_VAL 64

typedef struct { char name[32]; int is_int; } Column;
typedef struct { char v[MAX_COLS][MAX_VAL]; } Row;
typedef struct {
    char name[32];
    int ncols;
    Column cols[MAX_COLS];
    int nrows;
    int npages;
    struct Loc { int page; short slot; } *loc; // 8 bytes/row in RAM
    int loc_cap;
} Table; // rows live on disk, variable length, in <name>.tbl

static Table tables[MAX_TABLES];
static int ntables = 0;
static int in_tx = 0;
// Snapshot for ROLLBACK: a full copy taken at BEGIN.
static Table snap[MAX_TABLES];
static int snap_ntables = 0;


// ---- v2: AES-256 encryption, B-Tree index, locks ----
static const unsigned int SHA_K[64]={
0x428a2f98,0x71374491,0xb5c0fbcf,0xe9b5dba5,0x3956c25b,0x59f111f1,0x923f82a4,0xab1c5ed5,
0xd807aa98,0x12835b01,0x243185be,0x550c7dc3,0x72be5d74,0x80deb1fe,0x9bdc06a7,0xc19bf174,
0xe49b69c1,0xefbe4786,0x0fc19dc6,0x240ca1cc,0x2de92c6f,0x4a7484aa,0x5cb0a9dc,0x76f988da,
0x983e5152,0xa831c66d,0xb00327c8,0xbf597fc7,0xc6e00bf3,0xd5a79147,0x06ca6351,0x14292967,
0x27b70a85,0x2e1b2138,0x4d2c6dfc,0x53380d13,0x650a7354,0x766a0abb,0x81c2c92e,0x92722c85,
0xa2bfe8a1,0xa81a664b,0xc24b8b70,0xc76c51a3,0xd192e819,0xd6990624,0xf40e3585,0x106aa070,
0x19a4c116,0x1e376c08,0x2748774c,0x34b0bcb5,0x391c0cb3,0x4ed8aa4a,0x5b9cca4f,0x682e6ff3,
0x748f82ee,0x78a5636f,0x84c87814,0x8cc70208,0x90befffa,0xa4506ceb,0xbef9a3f7,0xc67178f2};
#define ROR(x,n) (((x)>>(n))|((x)<<(32-(n))))
// Role: SHA-256 of password -> 32-byte AES-256 key.
static void sha256(const unsigned char *msg,int len,unsigned char out[32]){
    unsigned int h[8]={0x6a09e667,0xbb67ae85,0x3c6ef372,0xa54ff53a,0x510e527f,0x9b05688c,0x1f83d9ab,0x5be0cd19};
    unsigned char block[128]; int total=((len+9+63)/64)*64;
    memset(block,0,sizeof block); memcpy(block,msg,len); block[len]=0x80;
    unsigned long long bits=(unsigned long long)len*8;
    for(int i=0;i<8;i++) block[total-1-i]=(bits>>(8*i))&0xff;
    for(int off=0;off<total;off+=64){
        unsigned int w[64];
        for(int i=0;i<16;i++) w[i]=(block[off+i*4]<<24)|(block[off+i*4+1]<<16)|(block[off+i*4+2]<<8)|block[off+i*4+3];
        for(int i=16;i<64;i++){
            unsigned int s0=ROR(w[i-15],7)^ROR(w[i-15],18)^(w[i-15]>>3);
            unsigned int s1=ROR(w[i-2],17)^ROR(w[i-2],19)^(w[i-2]>>10);
            w[i]=w[i-16]+s0+w[i-7]+s1;
        }
        unsigned int a=h[0],b=h[1],c=h[2],d=h[3],e=h[4],f=h[5],g=h[6],hh=h[7];
        for(int i=0;i<64;i++){
            unsigned int S1=ROR(e,6)^ROR(e,11)^ROR(e,25);
            unsigned int ch=(e&f)^(~e&g);
            unsigned int t1=hh+S1+ch+SHA_K[i]+w[i];
            unsigned int S0=ROR(a,2)^ROR(a,13)^ROR(a,22);
            unsigned int maj=(a&b)^(a&c)^(b&c);
            unsigned int t2=S0+maj;
            hh=g;g=f;f=e;e=d+t1;d=c;c=b;b=a;a=t1+t2;
        }
        h[0]+=a;h[1]+=b;h[2]+=c;h[3]+=d;h[4]+=e;h[5]+=f;h[6]+=g;h[7]+=hh;
    }
    for(int i=0;i<8;i++){ out[i*4]=h[i]>>24; out[i*4+1]=h[i]>>16; out[i*4+2]=h[i]>>8; out[i*4+3]=h[i]; }
}
static unsigned char aes_key[32]; static int encryption_on=0;
static int session_id=1;

// ---- PBKDF2-HMAC-SHA256 (RFC 8018) ----
// Role: HMAC-SHA256(key,msg) -> 32 bytes, built on sha256 above.
static void hmac_sha256(const unsigned char *key,int klen,
                        const unsigned char *msg,int mlen,unsigned char out[32]){
    unsigned char k[64]={0}, buf[64+64];
    if(klen>64) sha256(key,klen,k); else memcpy(k,key,klen);
    for(int i=0;i<64;i++) buf[i]=k[i]^0x36;
    memcpy(buf+64,msg,mlen);
    unsigned char inner[32]; sha256(buf,64+mlen,inner);
    for(int i=0;i<64;i++) buf[i]=k[i]^0x5c;
    memcpy(buf+64,inner,32);
    sha256(buf,96,out);
}
#define PBKDF2_ITERS 210000
// Role: load the 16-byte salt from minisql.salt, or create it once.
// Salt is not secret: its job is making every database unique,
// so a precomputed table for one password helps nowhere else.
static void load_salt(unsigned char salt[16]){
    FILE *f=fopen("minisql.salt","r");
    if(f){
        int ok=1;
        for(int i=0;i<16;i++) if(fscanf(f,"%2hhx",&salt[i])!=1) ok=0;
        fclose(f);
        if(ok) return;
    }
    srand((unsigned)(time(NULL)^clock()));
    for(int i=0;i<16;i++) salt[i]=rand()&0xff;
    f=fopen("minisql.salt","w");
    if(f){ for(int i=0;i<16;i++) fprintf(f,"%02x",salt[i]); fclose(f); }
}
// Role: PBKDF2: repeat HMAC 210k times, XOR-folding every round.
// One guess now costs 210k hashes instead of 1: brute force dies.
static void pbkdf2(const char *pw,const unsigned char salt[16],unsigned char out[32]){
    unsigned char msg[20]; memcpy(msg,salt,16);
    msg[16]=0; msg[17]=0; msg[18]=0; msg[19]=1; // block index 1, big-endian
    unsigned char u[32];
    hmac_sha256((const unsigned char*)pw,strlen(pw),msg,20,u);
    memcpy(out,u,32);
    for(int i=1;i<PBKDF2_ITERS;i++){
        hmac_sha256((const unsigned char*)pw,strlen(pw),u,32,u);
        for(int j=0;j<32;j++) out[j]^=u[j];
    }
}

// Role: set AES key from password via PBKDF2-HMAC-SHA256 + salt.
static void set_key(const char *pw){
    unsigned char salt[16]; load_salt(salt);
    pbkdf2(pw,salt,aes_key);
    encryption_on=1;
}
// Role: multiply by x in GF(2^8).
static unsigned char xtime(unsigned char x){ return (x<<1)^((x>>7)*0x1b); }
// Role: multiply two bytes in GF(2^8).
static unsigned char gmul(unsigned char a,unsigned char b){
    unsigned char r=0; while(b){ if(b&1) r^=a; a=xtime(a); b>>=1; } return r;
}
// Role: build AES S-box mathematically (inverse + affine), no table typos.
static unsigned char sbox[256]; static int sbox_ready=0;
static void sbox_init(void){
    if(sbox_ready) return; sbox_ready=1;
    for(int i=0;i<256;i++){
        unsigned char inv=0;
        if(i){ for(int j=1;j<256;j++) if(gmul(i,j)==1){ inv=j; break; } }
        unsigned char s=inv;
        s^=(inv<<1)|(inv>>7); s^=(inv<<2)|(inv>>6);
        s^=(inv<<3)|(inv>>5); s^=(inv<<4)|(inv>>4);
        sbox[i]=s^0x63;
    }
}
static unsigned char round_keys[240];
// Role: AES-256 key expansion into 15 round keys.
static void aes_expand(void){
    sbox_init(); memcpy(round_keys,aes_key,32);
    unsigned char rcon=1;
    for(int i=8;i<60;i++){
        unsigned char t[4]; memcpy(t,round_keys+(i-1)*4,4);
        if(i%8==0){
            unsigned char tmp=t[0];
            t[0]=sbox[t[1]]^rcon; t[1]=sbox[t[2]]; t[2]=sbox[t[3]]; t[3]=sbox[tmp];
            rcon=xtime(rcon);
        }else if(i%8==4){ for(int j=0;j<4;j++) t[j]=sbox[t[j]]; }
        for(int j=0;j<4;j++) round_keys[i*4+j]=round_keys[(i-8)*4+j]^t[j];
    }
}
// Role: encrypt one 16-byte block, AES-256, 14 rounds (FIPS 197).
static void aes_block(unsigned char s[16]){
    aes_expand();
    for(int i=0;i<16;i++) s[i]^=round_keys[i];
    for(int round=1;round<=14;round++){
        for(int i=0;i<16;i++) s[i]=sbox[s[i]];
        unsigned char t[16]; memcpy(t,s,16);
        for(int r=0;r<4;r++) for(int c=0;c<4;c++) s[c*4+r]=t[((c+r)%4)*4+r];
        if(round<14){
            for(int c=0;c<4;c++){
                unsigned char *x=s+c*4;
                unsigned char a0=x[0],a1=x[1],a2=x[2],a3=x[3];
                x[0]=gmul(a0,2)^gmul(a1,3)^a2^a3;
                x[1]=a0^gmul(a1,2)^gmul(a2,3)^a3;
                x[2]=a0^a1^gmul(a2,2)^gmul(a3,3);
                x[3]=gmul(a0,3)^a1^a2^gmul(a3,2);
            }
        }
        for(int i=0;i<16;i++) s[i]^=round_keys[round*16+i];
    }
}
// Role: AES-256-CTR encrypt/decrypt any length; nonce per record/page.
static void crypt_buf(unsigned char *buf,int len,unsigned long long nonce){
    if(!encryption_on) return;
    unsigned long long counter=0;
    for(int off=0;off<len;off+=16){
        unsigned char block[16]={0};
        for(int i=0;i<8;i++){ block[i]=(nonce>>(8*i))&0xff; block[8+i]=(counter>>(8*i))&0xff; }
        aes_block(block);
        int chunk=len-off; if(chunk>16) chunk=16;
        for(int i=0;i<chunk;i++) buf[off+i]^=block[i];
        counter++;
    }
}
// Role: checksum to detect corrupted page.
static unsigned int checksum(const unsigned char *b,int n){
    unsigned int h=2166136261u;
    for(int i=0;i<n;i++){ h^=b[i]; h*=16777619u; }
    return h;
}
// ---- B-Tree index (order 4) ----
#define BT_MAX 3
typedef struct BTNode{ int n; long keys[BT_MAX]; int rows[BT_MAX]; struct BTNode *child[BT_MAX+1]; int leaf; } BTNode;
typedef struct { char table[32]; char col[32]; BTNode *root; } Index;
static Index indexes[16]; static int nindexes=0;
static BTNode *bt_new(int leaf){ BTNode *n=calloc(1,sizeof(BTNode)); n->leaf=leaf; return n; }
static void bt_insert_nonfull(BTNode *x,long key,int row);
// Role: split a full child, lifting middle key.
static void bt_split(BTNode *x,int i){
    BTNode *y=x->child[i]; BTNode *z=bt_new(y->leaf);
    z->n=1; z->keys[0]=y->keys[2]; z->rows[0]=y->rows[2];
    if(!y->leaf){ z->child[0]=y->child[2]; z->child[1]=y->child[3]; }
    long midk=y->keys[1]; int midr=y->rows[1]; y->n=1;
    for(int j=x->n;j>i;j--){ x->child[j+1]=x->child[j]; x->keys[j]=x->keys[j-1]; x->rows[j]=x->rows[j-1]; }
    x->child[i+1]=z; x->keys[i]=midk; x->rows[i]=midr; x->n++;
}
static void bt_insert_nonfull(BTNode *x,long key,int row){
    int i=x->n-1;
    if(x->leaf){
        while(i>=0 && key<x->keys[i]){ x->keys[i+1]=x->keys[i]; x->rows[i+1]=x->rows[i]; i--; }
        x->keys[i+1]=key; x->rows[i+1]=row; x->n++;
    }else{
        while(i>=0 && key<x->keys[i]) i--;
        i++;
        if(x->child[i]->n==BT_MAX){ bt_split(x,i); if(key>x->keys[i]) i++; }
        bt_insert_nonfull(x->child[i],key,row);
    }
}
// Role: insert key->row into B-Tree.
static void bt_insert(Index *ix,long key,int row){
    if(!ix->root) ix->root=bt_new(1);
    if(ix->root->n==BT_MAX){ BTNode *r=bt_new(0); r->child[0]=ix->root; ix->root=r; bt_split(r,0); }
    bt_insert_nonfull(ix->root,key,row);
}

// Role: search B-Tree for key, collect matching row numbers.
static void bt_search(BTNode *x,long key,int *out,int *cnt,int max){
    if(!x||*cnt>=max) return;
    int i=0;
    while(i<x->n && key>x->keys[i]) i++;
    if(i<x->n && key==x->keys[i] && *cnt<max) out[(*cnt)++]=x->rows[i];
    if(!x->leaf){
        bt_search(x->child[i],key,out,cnt,max);
        if(i<x->n && key==x->keys[i]) bt_search(x->child[i+1],key,out,cnt,max);
    }
}
// Role: find index for table+column, or NULL.
static Index *find_index(const char *t,const char *c){
    for(int i=0;i<nindexes;i++)
        if(!strcmp(indexes[i].table,t)&&!strcmp(indexes[i].col,c)) return &indexes[i];
    return NULL;
}
// ---- per-table READ/WRITE locks by session ----
typedef struct { char table[32]; int mode; int owner; } Lock;
static Lock locks[64]; static int nlocks=0;
// Role: can current session access table?
static int lock_allowed(const char *t,int write){
    for(int i=0;i<nlocks;i++){
        if(strcmp(locks[i].table,t)||locks[i].owner==session_id) continue;
        if(write||locks[i].mode==2) return 0;
    }
    return 1;
}

// Role: find a table by name, or NULL.
static Table *find_table(const char *name) {
    for (int i = 0; i < ntables; i++)
        if (!strcmp(tables[i].name, name)) return &tables[i];
    return NULL;
}
// Role: find a column index inside a table, or -1.
static int find_col(Table *t, const char *name) {
    for (int i = 0; i < t->ncols; i++)
        if (!strcmp(t->cols[i].name, name)) return i;
    return -1;
}


// ---- disk row store: slotted pages, variable-length records ----
// Page layout (4096 bytes):
//   [nslots:2][free_end:2][slot dir: offset:2 len:2 ...] ... free ...
//   ... records packed from the end, each value = [len:1][bytes]
// A product row is ~16 bytes now, not 1024.
#define CACHE_PAGES 32
typedef struct { int table; long page; int dirty; long use;
    unsigned long long gen; unsigned char data[4096]; } Page;
static Page cache[CACHE_PAGES]; static long cache_clock=0; static int cache_ready=0;
static void tbl_filename(Table *t,char *out){ snprintf(out,64,"%s.tbl",t->name); }
// Role: read/write a 16-bit little-endian value (portable format).
static int get16(unsigned char *p){ return p[0]|(p[1]<<8); }
static void put16(unsigned char *p,int v){ p[0]=v&0xff; p[1]=(v>>8)&0xff; }
// Role: write cached page to disk, AES-encrypted, fresh generation.
static void page_flush(Page *p){
    if(!p->dirty||p->table<0) return;
    char fn[64]; tbl_filename(&tables[p->table],fn);
    FILE *f=fopen(fn,"r+b"); if(!f) f=fopen(fn,"w+b"); if(!f) return;
    p->gen=((unsigned long long)time(NULL)<<20)^(++cache_clock)^(p->page<<7)^p->table;
    unsigned char buf[4096]; memcpy(buf,p->data,4096);
    crypt_buf(buf,4096,p->gen);
    fseek(f,p->page*(8+4+4096),SEEK_SET);
    fwrite(&p->gen,8,1,f);
    unsigned int crc=checksum(p->data,4096); fwrite(&crc,4,1,f);
    fwrite(buf,1,4096,f);
    fclose(f); p->dirty=0;
}
static void cache_flush_all(void){ if(cache_ready) for(int i=0;i<CACHE_PAGES;i++) page_flush(&cache[i]); }
static void cache_invalidate(int table){
    if(!cache_ready) return;
    for(int i=0;i<CACHE_PAGES;i++) if(cache[i].table==table){ cache[i].table=-1; cache[i].dirty=0; }
}
// Role: get page into cache, evicting LRU; new page = empty slotted page.
static Page *page_get(int table,long page){
    if(!cache_ready){ for(int i=0;i<CACHE_PAGES;i++) cache[i].table=-1; cache_ready=1; }
    Page *victim=&cache[0];
    for(int i=0;i<CACHE_PAGES;i++){
        if(cache[i].table==table&&cache[i].page==page){ cache[i].use=++cache_clock; return &cache[i]; }
        if(cache[i].table<0) victim=&cache[i];
        else if(victim->table>=0&&cache[i].use<victim->use) victim=&cache[i];
    }
    page_flush(victim);
    victim->table=table; victim->page=page; victim->dirty=0; victim->use=++cache_clock;
    memset(victim->data,0,4096); put16(victim->data+2,4096); victim->gen=0;
    char fn[64]; tbl_filename(&tables[table],fn);
    FILE *f=fopen(fn,"rb");
    if(f){
        fseek(f,page*(8+4+4096),SEEK_SET);
        unsigned int crc;
        if(fread(&victim->gen,8,1,f)==1&&fread(&crc,4,1,f)==1&&fread(victim->data,1,4096,f)==4096){
            crypt_buf(victim->data,4096,victim->gen);
            if(checksum(victim->data,4096)!=crc){ memset(victim->data,0,4096); put16(victim->data+2,4096); }
        }
        fclose(f);
    }
    return victim;
}
// Role: encode a row as [len][bytes] per column. Returns byte count.
static int encode_row(Table *t,Row *row,unsigned char *buf){
    int n=0;
    for(int c=0;c<t->ncols;c++){
        int len=strlen(row->v[c]);
        buf[n++]=len; memcpy(buf+n,row->v[c],len); n+=len;
    }
    return n;
}
// Role: decode variable-length record back into a Row.
static void decode_row(Table *t,unsigned char *buf,Row *row){
    memset(row,0,sizeof *row); int n=0;
    for(int c=0;c<t->ncols;c++){
        int len=buf[n++];
        memcpy(row->v[c],buf+n,len); row->v[c][len]=0; n+=len;
    }
}
// Role: insert record into a page; returns slot, or -1 if no room.
static int page_insert(Page *p,unsigned char *rec,int len){
    int nslots=get16(p->data), free_end=get16(p->data+2);
    int dir_end=4+nslots*4;
    int slot=-1;
    for(int i=0;i<nslots;i++) if(get16(p->data+4+i*4+2)==0){ slot=i; break; }
    int need=len+(slot<0?4:0);
    if(free_end-dir_end<need) return -1;
    free_end-=len;
    memcpy(p->data+free_end,rec,len);
    put16(p->data+2,free_end);
    if(slot<0){ slot=nslots; put16(p->data,nslots+1); }
    put16(p->data+4+slot*4,free_end);
    put16(p->data+4+slot*4+2,len);
    p->dirty=1;
    return slot;
}
// Role: append record to table (last page, or a fresh page).
static void record_append(Table *t,unsigned char *rec,int len,int *out_page,int *out_slot){
    int ti=(int)(t-tables);
    if(t->npages==0) t->npages=1;
    Page *p=page_get(ti,t->npages-1);
    int slot=page_insert(p,rec,len);
    if(slot<0){
        t->npages++;
        p=page_get(ti,t->npages-1);
        slot=page_insert(p,rec,len);
    }
    *out_page=t->npages-1; *out_slot=slot;
}
// Role: read row r via location directory; 0 if deleted.
static int row_get(Table *t,int r,Row *out){
    int pg=t->loc[r].page, slot=t->loc[r].slot;
    Page *p=page_get((int)(t-tables),pg);
    int len=get16(p->data+4+slot*4+2);
    if(len==0) return 0;
    decode_row(t,p->data+get16(p->data+4+slot*4),out);
    return 1;
}
// Role: write row r: append if new, in-place if fits, else relocate.
static void row_put(Table *t,int r,Row *in){
    unsigned char rec[MAX_COLS*(MAX_VAL)]; int len=encode_row(t,in,rec);
    if(r>=t->nrows){ // new row: grow location directory
        if(r>=t->loc_cap){
            t->loc_cap=t->loc_cap?t->loc_cap*2:64;
            t->loc=realloc(t->loc,sizeof(*t->loc)*t->loc_cap);
        }
        record_append(t,rec,len,&t->loc[r].page,&t->loc[r].slot);
        return;
    }
    Page *p=page_get((int)(t-tables),t->loc[r].page);
    int slot=t->loc[r].slot;
    int old_len=get16(p->data+4+slot*4+2);
    if(len<=old_len){
        memcpy(p->data+get16(p->data+4+slot*4),rec,len);
        put16(p->data+4+slot*4+2,len); p->dirty=1;
    }else{ // grew: tombstone old slot, append elsewhere
        put16(p->data+4+slot*4+2,0); p->dirty=1;
        record_append(t,rec,len,&t->loc[r].page,&t->loc[r].slot);
    }
}
// Role: tombstone row r (slot length 0, space reusable by new rows).
static void row_delete(Table *t,int r){
    Page *p=page_get((int)(t-tables),t->loc[r].page);
    put16(p->data+4+t->loc[r].slot*4+2,0); p->dirty=1;
}
// Role: copy file byte by byte.
static void copy_file(const char *a,const char *b){
    FILE *in=fopen(a,"rb"),*out=fopen(b,"wb");
    if(!in||!out){ if(in)fclose(in); if(out)fclose(out); return; }
    char buf[8192]; size_t n;
    while((n=fread(buf,1,8192,in))>0) fwrite(buf,1,n,out);
    fclose(in); fclose(out);
}
// Role: snapshot = copy .tbl files to .snap.
static void snapshot_save(void) {
    cache_flush_all(); snap_ntables = ntables;
    for (int i = 0; i < ntables; i++) {
        snap[i] = tables[i];
        snap[i].loc = malloc(sizeof(*snap[i].loc)*(tables[i].loc_cap?tables[i].loc_cap:1));
        memcpy(snap[i].loc, tables[i].loc, sizeof(*snap[i].loc)*tables[i].nrows);
        char a[64],b[64]; snprintf(a,64,"%s.tbl",tables[i].name); snprintf(b,64,"%s.snap",tables[i].name);
        copy_file(a,b);
    }
}
// Role: restore tables from the snapshot, discarding tx changes.
static void snapshot_restore(void) {
    for (int i = 0; i < ntables; i++) cache_invalidate(i);
    ntables = snap_ntables;
    for (int i = 0; i < ntables; i++) {
        free(tables[i].loc);
        tables[i] = snap[i];
        char a[64],b[64]; snprintf(a,64,"%s.snap",tables[i].name); snprintf(b,64,"%s.tbl",tables[i].name);
        copy_file(a,b);
    }
}
// Role: append a statement to WAL and replica BEFORE applying it.
// Enemy 2 (crash) and enemy 4 (total death) live here.
static unsigned long long wal_nonce=1;
static void wal_write(const char *sql) {
    const char *files[2] = {"wal.log", "replica.log"};
    for (int i = 0; i < 2; i++) {
        FILE *f = fopen(files[i], "a");
        if (!f) continue;
        if (encryption_on) {
            int len=strlen(sql); unsigned char *buf=malloc(len);
            memcpy(buf,sql,len); crypt_buf(buf,len,wal_nonce);
            fprintf(f,"ENC %llu ",wal_nonce);
            for(int j=0;j<len;j++) fprintf(f,"%02x",buf[j]);
            fprintf(f,"\n"); free(buf);
        } else fprintf(f, "%s\n", sql);
        fflush(f); fclose(f);
    }
    wal_nonce++;
}
// Role: split text by a separator into trimmed tokens.
static int split(char *s, char sep, char out[][MAX_VAL], int max) {
    int n = 0; char *p = s;
    while (p && n < max) {
        char *next = strchr(p, sep);
        if (next) *next = 0;
        while (isspace((unsigned char)*p)) p++;
        char *e = p + strlen(p);
        while (e > p && (isspace((unsigned char)e[-1]) || e[-1] == ';')) *--e = 0;
        if (*p == '\'') { p++; e = p + strlen(p); if (e > p && e[-1] == '\'') e[-1] = 0; }
        strncpy(out[n++], p, MAX_VAL - 1);
        p = next ? next + 1 : NULL;
    }
    return n;
}
// Role: test one row against "col op value" (op: = > <). No WHERE = true.
static int match_where(Table *t, Row *r, const char *where) {
    if (!where || !*where) return 1;
    char buf[256]; strncpy(buf, where, 255); buf[255] = 0;
    char col[32], op[4], val[MAX_VAL];
    if (sscanf(buf, "%31s %3s %63s", col, op, val) != 3) return 0;
    int c = find_col(t, col);
    if (c < 0) return 0;
    char *v = r->v[c];
    if (val[0] == '\'') { memmove(val, val + 1, strlen(val)); val[strlen(val) - 1] = 0; }
    if (t->cols[c].is_int) {
        long a = atol(v), b = atol(val);
        if (!strcmp(op, "=")) return a == b;
        if (!strcmp(op, ">")) return a > b;
        if (!strcmp(op, "<")) return a < b;
    } else {
        int cmp = strcmp(v, val);
        if (!strcmp(op, "=")) return cmp == 0;
        if (!strcmp(op, ">")) return cmp > 0;
        if (!strcmp(op, "<")) return cmp < 0;
    }
    return 0;
}
// Role: execute CREATE TABLE name (col TYPE, ...).
static void do_create(char *sql) {
    char name[32]; char *open = strchr(sql, '('), *close = strrchr(sql, ')');
    if (!open || !close || sscanf(sql, "%*s %*s %31s", name) != 1) { puts("ERR syntax"); return; }
    if (find_table(name)) { puts("ERR table exists"); return; }
    if (ntables >= MAX_TABLES) { puts("ERR too many tables"); return; }
    *close = 0;
    char parts[MAX_COLS][MAX_VAL];
    int n = split(open + 1, ',', parts, MAX_COLS);
    Table *t = &tables[ntables];
    memset(t, 0, sizeof *t);
    strncpy(t->name, name, 31);
    t->ncols = n;
    for (int i = 0; i < n; i++) {
        char type[16] = "";
        sscanf(parts[i], "%31s %15s", t->cols[i].name, type);
        t->cols[i].is_int = !strcmp(type,"INT") || !strcmp(type,"REAL"); // TEXT/BLOB/NULL kept as text
    }
    cache_invalidate(ntables);
    { char fn[64]; snprintf(fn,64,"%s.tbl",name); FILE *f=fopen(fn,"wb"); if(f) fclose(f); }
    ntables++;
    puts("OK table created");
}
// Role: execute INSERT INTO t VALUES (v, v, ...).
static void do_insert(char *sql) {
    char name[32]; char *open = strchr(sql, '('), *close = strrchr(sql, ')');
    if (!open || !close || sscanf(sql, "%*s %*s %31s", name) != 1) { puts("ERR syntax"); return; }
    Table *t = find_table(name);
    if (!t) { puts("ERR no table"); return; }
    if (t->nrows >= MAX_ROWS) { puts("ERR table full"); return; }
    *close = 0;
    char vals[MAX_COLS][MAX_VAL];
    int n = split(open + 1, ',', vals, MAX_COLS);
    if (n != t->ncols) { puts("ERR column count"); return; }
    Row row; memset(&row,0,sizeof row);
    for (int i = 0; i < n; i++) strncpy(row.v[i], vals[i], MAX_VAL - 1);
    row_put(t,t->nrows,&row);
    for(int i=0;i<nindexes;i++) if(!strcmp(indexes[i].table,t->name)){
        int c=find_col(t,indexes[i].col);
        if(c>=0) bt_insert(&indexes[i],atol(row.v[c]),t->nrows);
    }
    t->nrows++;
    puts("OK inserted");
}
// Role: execute SELECT cols|* FROM t [WHERE col op value].
static void do_select(char *sql) {
    char *from = strstr(sql, " FROM ");
    if (!from) { puts("ERR syntax"); return; }
    char cols_part[256]; size_t len = from - (sql + 7);
    if (len > 255) len = 255;
    memcpy(cols_part, sql + 7, len); cols_part[len] = 0;
    char name[32]; sscanf(from + 6, "%31s", name);
    char *w = strstr(from, " WHERE ");
    Table *t = find_table(name);
    if (!t) { puts("ERR no table"); return; }
    int want[MAX_COLS], nw = 0;
    if (strchr(cols_part, '*')) { for (int i = 0; i < t->ncols; i++) want[nw++] = i; }
    else {
        char parts[MAX_COLS][MAX_VAL];
        int n = split(cols_part, ',', parts, MAX_COLS);
        for (int i = 0; i < n; i++) {
            int c = find_col(t, parts[i]);
            if (c < 0) { puts("ERR no column"); return; }
            want[nw++] = c;
        }
    }
    int shown = 0;
    // Index path: WHERE col = number + index on col -> B-Tree lookup,
    // no full scan. Rows are still verified, so stale entries are safe.
    if (w) {
        char col[32],op[4],val[MAX_VAL];
        if (sscanf(w+7,"%31s %3s %63s",col,op,val)==3 && !strcmp(op,"=")) {
            Index *ix=find_index(t->name,col);
            int c=find_col(t,col);
            if (ix && c>=0 && t->cols[c].is_int) {
                int hits[1024],nh=0;
                bt_search(ix->root,atol(val),hits,&nh,1024);
                for(int h=0;h<nh;h++){
                    Row row; if(!row_get(t,hits[h],&row)) continue;
                    if(!match_where(t,&row,w+7)) continue;
                    printf("ROW");
                    for(int i=0;i<nw;i++) printf(" %s=%s",t->cols[want[i]].name,row.v[want[i]]);
                    puts(""); shown++;
                }
                printf("OK rows=%d (index)\n",shown);
                return;
            }
        }
    }
    for (int r = 0; r < t->nrows; r++) {
        Row row; if(!row_get(t,r,&row)) continue;
        if (!match_where(t, &row, w ? w + 7 : NULL)) continue;
        printf("ROW");
        for (int i = 0; i < nw; i++) printf(" %s=%s", t->cols[want[i]].name, row.v[want[i]]);
        puts("");
        shown++;
    }
    printf("OK rows=%d\n", shown);
}
// Role: execute UPDATE t SET col = value [WHERE ...].
static void do_update(char *sql) {
    char name[32], col[32], val[MAX_VAL];
    if (sscanf(sql, "%*s %31s %*s %31s = %63s", name, col, val) != 3) { puts("ERR syntax"); return; }
    Table *t = find_table(name);
    if (!t) { puts("ERR no table"); return; }
    int c = find_col(t, col);
    if (c < 0) { puts("ERR no column"); return; }
    if (val[0] == '\'') { memmove(val, val + 1, strlen(val)); val[strlen(val) - 1] = 0; }
    char *w = strstr(sql, " WHERE ");
    int changed = 0;
    for (int r = 0; r < t->nrows; r++) {
        Row row; if(!row_get(t,r,&row)) continue;
        if (match_where(t, &row, w ? w + 7 : NULL)) {
            strncpy(row.v[c], val, MAX_VAL - 1); row_put(t,r,&row); changed++;
            for(int i=0;i<nindexes;i++)
                if(!strcmp(indexes[i].table,t->name)&&!strcmp(indexes[i].col,t->cols[c].name))
                    bt_insert(&indexes[i],atol(val),r);
        }
    }
    printf("OK updated=%d\n", changed);
}
// Role: execute DELETE FROM t [WHERE ...] by compacting rows.
static void do_delete(char *sql) {
    char name[32];
    if (sscanf(sql, "%*s %*s %31s", name) != 1) { puts("ERR syntax"); return; }
    Table *t = find_table(name);
    if (!t) { puts("ERR no table"); return; }
    char *w = strstr(sql, " WHERE ");
    int removed = 0;
    for (int r = 0; r < t->nrows; r++) {
        Row row; if(!row_get(t,r,&row)) continue;
        if (match_where(t, &row, w ? w + 7 : NULL)) { row_delete(t,r); removed++; }
    }
    printf("OK deleted=%d\n", removed);
}

static void exec_sql(char *sql,int replay);
// Role: serialize all tables as portable SQL text.
static char *serialize_all(int *out_len){
    int cap=1<<20,len=0; char *buf=malloc(cap);
    for(int i=0;i<ntables;i++){
        Table *t=&tables[i];
        len+=snprintf(buf+len,cap-len,"CREATE TABLE %s (",t->name);
        for(int c=0;c<t->ncols;c++) len+=snprintf(buf+len,cap-len,"%s%s %s",c?", ":"",t->cols[c].name,t->cols[c].is_int?"INT":"TEXT");
        len+=snprintf(buf+len,cap-len,");\n");
        for(int r=0;r<t->nrows;r++){
            Row row; if(!row_get(t,r,&row)) continue;
            len+=snprintf(buf+len,cap-len,"INSERT INTO %s VALUES (",t->name);
            for(int c=0;c<t->ncols;c++){
                if(t->cols[c].is_int) len+=snprintf(buf+len,cap-len,"%s%s",c?", ":"",row.v[c]);
                else len+=snprintf(buf+len,cap-len,"%s'%s'",c?", ":"",row.v[c]);
            }
            len+=snprintf(buf+len,cap-len,");\n");
            if(len>cap-4096){ cap*=2; buf=realloc(buf,cap); }
        }
    }
    *out_len=len; return buf;
}
// Role: SAVE data.pages: 4096-byte pages, header+checksum, AES encrypted.
static void do_save(void){
    cache_flush_all();
    int len; char *data=serialize_all(&len);
    FILE *f=fopen("data.pages","wb");
    if(!f){ puts("ERR cannot write data.pages"); free(data); return; }
    fwrite("MSQLPG01",1,8,f);
    int pages=(len+4095)/4096;
    for(int p=0;p<pages;p++){
        int chunk=len-p*4096; if(chunk>4096) chunk=4096;
        unsigned char page[4096]; memset(page,0,4096);
        memcpy(page,data+p*4096,chunk);
        unsigned int crc=checksum(page,chunk);
        crypt_buf(page,4096,p+1);
        fprintf(f,"%d %d %u\n",p,chunk,crc);
        fwrite(page,1,4096,f);
    }
    fclose(f); free(data);
    remove("wal.log"); remove("replica.log"); wal_nonce=1;
    printf("OK saved pages=%d bytes=%d\n",pages,len);
}
// Role: load data.pages at startup, verifying checksums.
static void load_pages(void){
    FILE *f=fopen("data.pages","rb"); if(!f) return;
    char magic[9]={0}; fread(magic,1,8,f);
    if(strcmp(magic,"MSQLPG01")){ fclose(f); return; }
    int cap=1<<20,len=0; char *data=malloc(cap);
    int p,chunk; unsigned int crc;
    while(fscanf(f,"%d %d %u\n",&p,&chunk,&crc)==3){
        unsigned char page[4096];
        if(fread(page,1,4096,f)!=4096) break;
        crypt_buf(page,4096,p+1);
        if(checksum(page,chunk)!=crc) break;
        if(len+chunk>cap){ cap*=2; data=realloc(data,cap); }
        memcpy(data+len,page,chunk); len+=chunk;
    }
    fclose(f); data[len]=0;
    fflush(stdout);
    FILE *nullf=fopen("NUL","w"); if(!nullf) nullf=fopen("/dev/null","w");
    FILE *saved=stdout; if(nullf){ stdout=nullf; db_out=nullf; }
    char *line=strtok(data,"\n");
    while(line){ exec_sql(line,1); line=strtok(NULL,"\n"); }
    stdout=saved; db_out=saved; if(nullf) fclose(nullf);
    free(data);
}
// Role: CREATE INDEX ON t (col): build B-Tree.
static void do_create_index(char *sql){
    char tname[32],col[32];
    if(sscanf(sql,"%*s %*s %*s %31s (%31[^)])",tname,col)!=2){ puts("ERR usage: CREATE INDEX ON t (col)"); return; }
    Table *t=find_table(tname); if(!t){ puts("ERR no table"); return; }
    int c=find_col(t,col); if(c<0){ puts("ERR no column"); return; }
    Index *ix=&indexes[nindexes++];
    strncpy(ix->table,tname,31); strncpy(ix->col,col,31); ix->root=NULL;
    for(int r=0;r<t->nrows;r++) bt_insert(ix,atol(row.v[c]),r);
    printf("OK index built rows=%d\n",t->nrows);
}


// Role: VACUUM one table: rewrite live rows into a fresh file,
// dropping tombstones and fragmented space. Row ids are compacted.
static void vacuum_table(Table *t){
    int ti=(int)(t-tables);
    cache_flush_all();
    char old_fn[64],new_fn[64];
    snprintf(old_fn,64,"%s.old",t->name);
    snprintf(new_fn,64,"%s.tbl",t->name);
    remove(old_fn);
    rename(new_fn,old_fn);
    cache_invalidate(ti);
    // keep a copy of the old location directory
    int old_nrows=t->nrows, old_pages=t->npages;
    struct Loc *old_loc=malloc(sizeof(*old_loc)*(old_nrows?old_nrows:1));
    memcpy(old_loc,t->loc,sizeof(*old_loc)*old_nrows);
    // fresh empty table file
    FILE *nf=fopen(new_fn,"wb"); if(nf) fclose(nf);
    t->npages=0; t->nrows=0;
    FILE *of=fopen(old_fn,"rb");
    unsigned char page[4096]; long loaded=-1;
    int live=0;
    for(int r=0;r<old_nrows;r++){
        if(!of) break;
        if(old_loc[r].page!=loaded){
            loaded=old_loc[r].page;
            memset(page,0,4096);
            fseek(of,loaded*(8+4+4096),SEEK_SET);
            unsigned long long gen; unsigned int crc;
            if(fread(&gen,8,1,of)==1&&fread(&crc,4,1,of)==1&&fread(page,1,4096,of)==4096)
                crypt_buf(page,4096,gen);
        }
        int slot=old_loc[r].slot;
        int len=get16(page+4+slot*4+2);
        if(len==0) continue; // tombstone: dropped forever
        Row row; decode_row(t,page+get16(page+4+slot*4),&row);
        row_put(t,live,&row);   // append into fresh file
        t->nrows=++live;
    }
    if(of) fclose(of);
    cache_flush_all();
    remove(old_fn);
    free(old_loc);
    for(int i=0;i<nindexes;i++) if(!strcmp(indexes[i].table,t->name)){
        indexes[i].root=NULL;
        int c=find_col(t,indexes[i].col);
        for(int r=0;r<t->nrows;r++){ Row row; if(row_get(t,r,&row)) bt_insert(&indexes[i],atol(row.v[c]),r); }
    }
    printf("OK vacuum %s rows %d->%d pages %d->%d\n",
           t->name,old_nrows,live,old_pages,t->npages);
}
// Role: VACUUM [table]: compact one table, or all tables.
static void do_vacuum(char *sql){
    char name[32]="";
    if(sscanf(sql,"%*s %31s",name)==1){
        Table *t=find_table(name);
        if(!t){ puts("ERR no table"); return; }
        vacuum_table(t);
    }else{
        for(int i=0;i<ntables;i++) vacuum_table(&tables[i]);
    }
}


// ============================================================
// LAYER: USERS AND AUTH
// Admin creates id+password. Id is permanent, password is not.
// TOTP adds a second factor for the admin.
// ============================================================

// Role: fill buffer from the OS random source. rand() seeded by
// time is predictable, so it must never make salts or secrets.
static void fill_random(unsigned char *buf,int n){
#ifdef _WIN32
    HMODULE adv=LoadLibraryA("bcrypt.dll");
    if(adv){
        typedef long (WINAPI *GenFn)(void*,unsigned char*,unsigned long,unsigned long);
        GenFn gen=(GenFn)GetProcAddress(adv,"BCryptGenRandom");
        if(gen&&gen(NULL,buf,n,0x00000002)==0) return; // system preferred RNG
    }
#else
    FILE *f=fopen("/dev/urandom","rb");
    if(f){ if(fread(buf,1,n,f)==(size_t)n){ fclose(f); return; } fclose(f); }
#endif
    // Last resort only if the OS source is unavailable.
    srand((unsigned)(time(NULL)^clock()));
    for(int i=0;i<n;i++) buf[i]=rand()&0xff;
}

// ---- users: admin creates id+password, client changes only password ----
// Stored in users.txt as: id salt_hex hash_hex is_admin
// Password itself is never stored: PBKDF2-HMAC-SHA256, per-user salt.
typedef struct { char id[32]; unsigned char salt[16]; unsigned char hash[32]; int admin; int ver; unsigned char totp[20]; int has_totp; } User;
typedef struct { char id[32]; int ver; } Tomb;
static Tomb tombs[256]; static int ntombs=0;
static User users[256]; static int nusers=0;
static char current_user[32]="admin"; static int current_admin=1; // local = admin
static void hex_encode(unsigned char *in,int n,char *out){
    for(int i=0;i<n;i++) sprintf(out+i*2,"%02x",in[i]);
}
static void hex_decode(char *in,unsigned char *out,int n){
    for(int i=0;i<n;i++) sscanf(in+i*2,"%2hhx",&out[i]);
}
// Role: find user by id.
static User *find_user(const char *id){
    for(int i=0;i<nusers;i++) if(!strcmp(users[i].id,id)) return &users[i];
    return NULL;
}
// Role: save users.txt (hashes only).
static void save_users(void){
    FILE *f=fopen("users.txt","w"); if(!f) return;
    for(int i=0;i<nusers;i++){
        char sh[33],hh[65];
        hex_encode(users[i].salt,16,sh); hex_encode(users[i].hash,32,hh);
        char th[41]; if(users[i].has_totp) hex_encode(users[i].totp,20,th); else strcpy(th,"-");
        fprintf(f,"%s %s %s %d %d %s\n",users[i].id,sh,hh,users[i].admin,users[i].ver,th);
    }
    for(int i=0;i<ntombs;i++) fprintf(f,"!%s %d\n",tombs[i].id,tombs[i].ver);
    fclose(f);
}
// Role: load users.txt at startup.
static void load_users(void){
    FILE *f=fopen("users.txt","r"); if(!f) return;
    char line[256];
    while(fgets(line,sizeof line,f)){
        if(line[0]=='!'){ Tomb *t=&tombs[ntombs++];
            sscanf(line+1,"%31s %d",t->id,&t->ver); continue; }
        char id[32],sh[33],hh[65],th[41]="-"; int adm,ver=1;
        if(nusers<256&&sscanf(line,"%31s %32s %64s %d %d %40s",id,sh,hh,&adm,&ver,th)>=4){
            User *u=&users[nusers++]; memset(u,0,sizeof *u);
            strncpy(u->id,id,31); hex_decode(sh,u->salt,16);
            hex_decode(hh,u->hash,32); u->admin=adm; u->ver=ver;
            if(strcmp(th,"-")){ hex_decode(th,u->totp,20); u->has_totp=1; }
        }
    }
    fclose(f);
}
// Role: set a user's password with fresh salt + PBKDF2.
static void set_user_password(User *u,const char *pw){
    fill_random(u->salt,16);
    pbkdf2(pw,u->salt,u->hash);
    u->ver++;
}
// Role: verify id+password. Returns user or NULL.
static User *check_login(const char *id,const char *pw){
    User *u=find_user(id); if(!u) return NULL;
    unsigned char h[32]; pbkdf2(pw,u->salt,h);
    return memcmp(h,u->hash,32)==0?u:NULL;
}

// ---- TOTP (RFC 6238): SHA1 + HMAC + Base32, authenticator apps ----
static unsigned rol32(unsigned x,int n){ return (x<<n)|(x>>(32-n)); }
// Role: SHA1 one-shot, needed only because authenticator apps use it.
static void sha1(const unsigned char *msg,int len,unsigned char out[20]){
    unsigned h[5]={0x67452301,0xEFCDAB89,0x98BADCFE,0x10325476,0xC3D2E1F0};
    int total=((len+9+63)/64)*64;
    unsigned char *m=calloc(total,1); memcpy(m,msg,len); m[len]=0x80;
    long long bits=(long long)len*8;
    for(int i=0;i<8;i++) m[total-1-i]=(bits>>(i*8))&0xff;
    for(int off=0;off<total;off+=64){
        unsigned w[80];
        for(int i=0;i<16;i++) w[i]=(m[off+i*4]<<24)|(m[off+i*4+1]<<16)|(m[off+i*4+2]<<8)|m[off+i*4+3];
        for(int i=16;i<80;i++) w[i]=rol32(w[i-3]^w[i-8]^w[i-14]^w[i-16],1);
        unsigned a=h[0],b=h[1],c=h[2],d=h[3],e=h[4];
        for(int i=0;i<80;i++){
            unsigned f,k;
            if(i<20){ f=(b&c)|(~b&d); k=0x5A827999; }
            else if(i<40){ f=b^c^d; k=0x6ED9EBA1; }
            else if(i<60){ f=(b&c)|(b&d)|(c&d); k=0x8F1BBCDC; }
            else { f=b^c^d; k=0xCA62C1D6; }
            unsigned tmp=rol32(a,5)+f+e+k+w[i];
            e=d; d=c; c=rol32(b,30); b=a; a=tmp;
        }
        h[0]+=a; h[1]+=b; h[2]+=c; h[3]+=d; h[4]+=e;
    }
    free(m);
    for(int i=0;i<5;i++) for(int j=0;j<4;j++) out[i*4+j]=(h[i]>>(24-j*8))&0xff;
}
// Role: HMAC-SHA1.
static void hmac_sha1(unsigned char *key,int klen,unsigned char *msg,int mlen,unsigned char out[20]){
    unsigned char k[64]={0},pad[64],inner[20];
    if(klen>64) sha1(key,klen,k); else memcpy(k,key,klen);
    unsigned char *buf=malloc(64+mlen);
    for(int i=0;i<64;i++) pad[i]=k[i]^0x36;
    memcpy(buf,pad,64); memcpy(buf+64,msg,mlen); sha1(buf,64+mlen,inner);
    for(int i=0;i<64;i++) pad[i]=k[i]^0x5c;
    memcpy(buf,pad,64); memcpy(buf+64,inner,20); sha1(buf,84,out);
    free(buf);
}
// Role: 6-digit code for a 30-second step.
static int totp_code(unsigned char secret[20],long long step){
    unsigned char msg[8];
    for(int i=0;i<8;i++) msg[7-i]=(step>>(i*8))&0xff;
    unsigned char h[20]; hmac_sha1(secret,20,msg,8,h);
    int off=h[19]&0x0f;
    int code=((h[off]&0x7f)<<24)|(h[off+1]<<16)|(h[off+2]<<8)|h[off+3];
    return code%1000000;
}
// Role: accept current step plus/minus one (clock drift).
static int totp_check(User *u,const char *code_str){
    if(!code_str||strlen(code_str)!=6) return 0;
    int given=atoi(code_str);
    long long step=time(NULL)/30;
    for(int d=-1;d<=1;d++) if(totp_code(u->totp,step+d)==given) return 1;
    return 0;
}
// Role: Base32 for showing the secret to authenticator apps.
static void base32_encode(unsigned char *in,int len,char *out){
    const char *A="ABCDEFGHIJKLMNOPQRSTUVWXYZ234567";
    int bits=0,val=0,o=0;
    for(int i=0;i<len;i++){ val=(val<<8)|in[i]; bits+=8;
        while(bits>=5){ out[o++]=A[(val>>(bits-5))&31]; bits-=5; } }
    if(bits) out[o++]=A[(val<<(5-bits))&31];
    out[o]=0;
}
static char last_totp_hex[41]="-";
// Role: CREATE USER id pass [ADMIN] / DROP USER id / PASSWD [id] newpass
// The id is permanent: there is deliberately no rename.
static int do_user_cmd(char *sql){
    char kw[16]="",kw2[16]=""; sscanf(sql,"%15s %15s",kw,kw2);
    if(!strcmp(kw,"CREATE")&&!strcmp(kw2,"USER")){
        if(!current_admin){ puts("ERR admin only"); return 1; }
        char id[32],pw[64],flag[16]="";
        if(sscanf(sql,"%*s %*s %31s %63s %15s",id,pw,flag)<2){ puts("ERR usage: CREATE USER id password [ADMIN]"); return 1; }
        if(find_user(id)){ puts("ERR id already exists, ids are permanent"); return 1; }
        int tk=0; for(int i=0;i<ntombs;i++) if(strcmp(tombs[i].id,id)) tombs[tk++]=tombs[i];
        ntombs=tk;
        User *u=&users[nusers++]; memset(u,0,sizeof *u);
        strncpy(u->id,id,31); u->admin=!strcmp(flag,"ADMIN");
        set_user_password(u,pw); save_users();
        printf("OK user %s created%s\n",id,u->admin?" (admin)":"");
        return 1;
    }
    if(!strcmp(kw,"DROP")&&!strcmp(kw2,"USER")){
        if(!current_admin){ puts("ERR admin only"); return 1; }
        char id[32]; sscanf(sql,"%*s %*s %31s",id);
        User *victim=find_user(id);
        if(victim&&ntombs<256){ strncpy(tombs[ntombs].id,id,31);
            tombs[ntombs].ver=victim->ver+1; ntombs++; }
        int keep=0;
        for(int i=0;i<nusers;i++) if(strcmp(users[i].id,id)) users[keep++]=users[i];
        nusers=keep; save_users(); puts("OK user dropped");
        return 1;
    }
    if(!strcmp(kw,"PASSWD")){
        char a[64]="",b[64]="";
        int n=sscanf(sql,"%*s %63s %63s",a,b);
        if(n==1){ // change my own password
            User *u=find_user(current_user);
            if(!u){ puts("ERR no such user"); return 1; }
            set_user_password(u,a); save_users();
            puts("OK password changed");
        }else if(n==2){ // admin resets someone else's
            if(!current_admin){ puts("ERR you can change only your own password"); return 1; }
            User *u=find_user(a);
            if(!u){ puts("ERR no such user"); return 1; }
            set_user_password(u,b); save_users();
            printf("OK password reset for %s\n",a);
        }else puts("ERR usage: PASSWD newpassword");
        return 1;
    }
    if(!strcmp(kw,"TOTP")){
        if(!current_admin){ puts("ERR admin only"); return 1; }
        User *u=find_user(current_user);
        if(!u){ puts("ERR no such user"); return 1; }
        if(!strcmp(kw2,"ON")){
            fill_random(u->totp,20);
            u->has_totp=1; u->ver++; save_users();
            hex_encode(u->totp,20,last_totp_hex);
            char b32[40]; base32_encode(u->totp,20,b32);
            printf("OK TOTP secret: %s\n",b32);
            printf("otpauth://totp/minisql:%s?secret=%s&issuer=minisql\n",u->id,b32);
        }else if(!strcmp(kw2,"OFF")){
            u->has_totp=0; u->ver++; save_users();
            strcpy(last_totp_hex,"-");
            puts("OK TOTP off");
        }else puts("ERR usage: TOTP ON or TOTP OFF");
        return 1;
    }
    if(!strcmp(kw,"SETTOTP")){ // cluster-internal: same secret everywhere
        char id[32],th[41];
        if(sscanf(sql,"%*s %31s %40s",id,th)==2){
            User *u=find_user(id);
            if(u){ if(strcmp(th,"-")){ hex_decode(th,u->totp,20); u->has_totp=1; }
                   else u->has_totp=0;
                   u->ver++; save_users(); }
        }
        puts("OK");
        return 1;
    }
    if(!strcmp(kw,"RENAME")&&!strcmp(kw2,"USER")){
        puts("ERR id cannot be changed");
        return 1;
    }
    return 0;
}

// Role: dispatch one SQL statement. Write statements are logged
// to WAL first (unless replaying). One process = serialized
// execution = enemy 1 (concurrency) answered.
static void exec_sql(char *sql, int replay) {
    char kw[16] = "";
    sscanf(sql, "%15s", kw);
    int is_write = !strcmp(kw,"CREATE") || !strcmp(kw,"INSERT") ||
                   !strcmp(kw,"UPDATE") || !strcmp(kw,"DELETE");
    if (!replay && (is_write || !strcmp(kw,"SELECT"))) {
        char tname[32]="";
        if(!strcmp(kw,"INSERT")||!strcmp(kw,"DELETE")) sscanf(sql,"%*s %*s %31s",tname);
        else if(!strcmp(kw,"UPDATE")) sscanf(sql,"%*s %31s",tname);
        else if(!strcmp(kw,"SELECT")){ char *fr=strstr(sql," FROM "); if(fr) sscanf(fr+6,"%31s",tname); }
        if(*tname && !lock_allowed(tname,is_write)){ puts("ERR locked by other session"); fflush(stdout); return; }
    }
    if (is_write && !replay && !in_tx) wal_write(sql);
    if (do_user_cmd(sql)) {}
    else if (!strcmp(kw,"KEY")) { char pw[128]=""; sscanf(sql,"%*s %127s",pw); set_key(pw); puts("OK AES-256 encryption on"); }
    else if (!strcmp(kw,"SESSION")) { sscanf(sql,"%*s %d",&session_id); printf("OK session=%d\n",session_id); }
    else if (!strcmp(kw,"LOCK")) {
        char t[32],m[16]; sscanf(sql,"%*s %31s %15s",t,m);
        if(!lock_allowed(t,!strcmp(m,"WRITE"))) puts("ERR locked by other session");
        else { strncpy(locks[nlocks].table,t,31); locks[nlocks].mode=!strcmp(m,"WRITE")?2:1; locks[nlocks].owner=session_id; nlocks++; puts("OK locked"); }
    }
    else if (!strcmp(kw,"UNLOCK")) {
        char t[32]; sscanf(sql,"%*s %31s",t); int keep=0;
        for(int i=0;i<nlocks;i++) if(strcmp(locks[i].table,t)||locks[i].owner!=session_id) locks[keep++]=locks[i];
        nlocks=keep; puts("OK unlocked");
    }
    else if (!strcmp(kw,"SAVE")) do_save();
    else if (!strcmp(kw,"VACUUM")) do_vacuum(sql);
    else if (!strcmp(kw,"CREATE") && strstr(sql,"INDEX")) do_create_index(sql);
    else if (!strcmp(kw, "CREATE")) do_create(sql);
    else if (!strcmp(kw, "INSERT")) do_insert(sql);
    else if (!strcmp(kw, "SELECT")) do_select(sql);
    else if (!strcmp(kw, "UPDATE")) do_update(sql);
    else if (!strcmp(kw, "DELETE")) do_delete(sql);
    else if (!strcmp(kw, "BEGIN")) { snapshot_save(); in_tx = 1; puts("OK tx started"); }
    else if (!strcmp(kw, "COMMIT")) { in_tx = 0; puts("OK committed"); }
    else if (!strcmp(kw, "ROLLBACK")) {
        if (in_tx) snapshot_restore();
        in_tx = 0; puts("OK rolled back");
    }
    else puts("ERR unknown SQL");
    fflush(stdout);
}
// Role: rebuild state by replaying WAL (or replica if WAL lost).
static void recover(void) {
    FILE *f = fopen("wal.log", "r");
    if (!f) f = fopen("replica.log", "r");
    if (!f) return;
    char line[1024];
    // silence OK answers during replay by redirecting stdout
    fflush(stdout);
    FILE *nullf = fopen("NUL", "w"); if (!nullf) nullf = fopen("/dev/null", "w");
    FILE *saved = stdout;
    if (nullf) stdout = nullf;
    while (fgets(line, sizeof line, f)) {
        line[strcspn(line, "\r\n")] = 0;
        if (!strncmp(line,"ENC ",4)) {
            char *hex=strchr(line+4,' '); if(!hex) continue;
            unsigned long long nonce=strtoull(line+4,NULL,10); hex++;
            int len=strlen(hex)/2; unsigned char *buf=malloc(len+1);
            for(int j=0;j<len;j++) sscanf(hex+j*2,"%2hhx",&buf[j]);
            buf[len]=0; crypt_buf(buf,len,nonce);
            exec_sql((char*)buf,1); free(buf);
        } else if (*line) exec_sql(line, 1);
    }
    stdout = saved;
    if (nullf) fclose(nullf);
    fclose(f);
}
// Role: recover, then serve SQL lines forever. Any language can
// drive this process through pipes: send a line, read the answer.

// ---- distributed layer: sharding across nodes, any OS ----
// nodes.txt: one line per node "id host port". Row owner =
// hash(first value) % nnodes. Client sees one database.
typedef struct { int id; char host[64]; int port; } Node;
static Node nodes[128]; static int nnodes=0, my_node=0;
static int promoted[128]; static int vote_term[128];
static int voted_for[128]; static int my_term[128];
static void load_nodes(const char *path){
    FILE *f=fopen(path,"r"); if(!f) return;
    while(nnodes<128 && fscanf(f,"%d %63s %d",&nodes[nnodes].id,nodes[nnodes].host,&nodes[nnodes].port)==3) nnodes++;
    fclose(f);
}
// Role: connect to a peer, send one SQL line, print its reply here.

// ============================================================
// LAYER: CLUSTER PEER AUTHENTICATION
// Internal messages (FWD/REPL/PROMO/VOTE/SYNC/DUMP) share the
// client port, so without this anyone could send DUMP and
// steal everything. Every peer message is wrapped as:
//   PEER <hmac-sha256 hex> <original message>
// signed with MINISQL_CLUSTER_SECRET, same on every node.
// ============================================================
static char cluster_secret[128]="";
static void peer_sign(const char *msg,char *out,int outsz){
    unsigned char mac[32];
    hmac_sha256((unsigned char*)cluster_secret,strlen(cluster_secret),
                (unsigned char*)msg,strlen(msg),mac);
    char hex[65];
    for(int i=0;i<32;i++) sprintf(hex+i*2,"%02x",mac[i]);
    snprintf(out,outsz,"PEER %s %s",hex,msg);
}
// Role: verify and strip the PEER wrapper. Returns inner message
// or NULL if the signature is wrong.
static char *peer_verify(char *line){
    if(strncmp(line,"PEER ",5)) return NULL;
    char *sp=strchr(line+5,' ');
    if(!sp) return NULL;
    char *inner=sp+1;
    char expect[8192]; peer_sign(inner,expect,sizeof expect);
    // constant-time compare of the signature part
    int diff=0;
    for(int i=0;i<64;i++) diff|=line[5+i]^expect[5+i];
    return diff?NULL:inner;
}

static int forward_to_p(Node *nd,const char *prefix,const char *sql){
    sock_t sk=socket(AF_INET,SOCK_STREAM,0);
    if(sk==INVALID_SOCKET) return 0;
    struct sockaddr_in a; memset(&a,0,sizeof a);
    a.sin_family=AF_INET; a.sin_port=htons(nd->port);
    a.sin_addr.s_addr=inet_addr(nd->host);
    if(connect(sk,(struct sockaddr*)&a,sizeof a)!=0){ sock_close(sk); return 0; }
    char buf[1200]; char inner[4096]; snprintf(inner,sizeof inner,"%s %s",prefix,sql);
    if(cluster_secret[0]){ char signed_msg[8192]; peer_sign(inner,signed_msg,sizeof signed_msg);
        snprintf(buf,sizeof buf,"%s\n",signed_msg); }
    else snprintf(buf,sizeof buf,"%s\n",inner);
    send(sk,buf,strlen(buf),0);
    char rbuf[4096]; int n; char tail[8]={0};
    while((n=recv(sk,rbuf,sizeof rbuf-1,0))>0){
        rbuf[n]=0;
        char *end=strstr(rbuf,"\nEND\n");
        if(end){ *end=0; if(*rbuf) fputs(rbuf,db_out); break; }
        fputs(rbuf,db_out);
        (void)tail;
    }
    sock_close(sk);
    return 1;
}
static int forward_to(Node *nd,const char *sql){ return forward_to_p(nd,"FWD",sql); }
// Role: extract shard key: first INSERT value, or WHERE col = value.
static int shard_key(char *sql,long *key){
    char kw[16]=""; sscanf(sql,"%15s",kw);
    if(!strcmp(kw,"INSERT")){
        char *o=strchr(sql,'('); if(!o) return 0;
        *key=atol(o+1); return 1;
    }
    char *w=strstr(sql," WHERE ");
    if(w){
        char col[32],op[4],val[64];
        if(sscanf(w+7,"%31s %3s %63s",col,op,val)==3&&!strcmp(op,"=")){
            *key=atol(val); return 1;
        }
    }
    return 0;
}

// Role: 2s receive timeout so elections never hang.
static void sock_timeout(sock_t sk){
#ifdef _WIN32
    DWORD ms=2000; setsockopt(sk,SOL_SOCKET,SO_RCVTIMEO,(char*)&ms,sizeof ms);
#else
    struct timeval tv={2,0}; setsockopt(sk,SOL_SOCKET,SO_RCVTIMEO,&tv,sizeof tv);
#endif
}
// Role: is a node reachable? Connect only, no SQL, no lock.
static int ping_node(Node *nd){
    sock_t sk=socket(AF_INET,SOCK_STREAM,0);
    if(sk==INVALID_SOCKET) return 0;
    struct sockaddr_in a; memset(&a,0,sizeof a);
    a.sin_family=AF_INET; a.sin_port=htons(nd->port); a.sin_addr.s_addr=inet_addr(nd->host);
    int ok=connect(sk,(struct sockaddr*)&a,sizeof a)==0;
    sock_close(sk); return ok;
}
// Role: ask one peer for its vote.
static int request_vote(Node *nd,int shard,int term){
    sock_t sk=socket(AF_INET,SOCK_STREAM,0);
    if(sk==INVALID_SOCKET) return 0;
    sock_timeout(sk);
    struct sockaddr_in a; memset(&a,0,sizeof a);
    a.sin_family=AF_INET; a.sin_port=htons(nd->port); a.sin_addr.s_addr=inet_addr(nd->host);
    if(connect(sk,(struct sockaddr*)&a,sizeof a)!=0){ sock_close(sk); return 0; }
    char buf[512],inner[64]; snprintf(inner,sizeof inner,"VOTE %d %d %d",shard,my_node,term);
    if(cluster_secret[0]){ char sm[512]; peer_sign(inner,sm,sizeof sm); snprintf(buf,sizeof buf,"%s\n",sm); }
    else snprintf(buf,sizeof buf,"%s\n",inner);
    send(sk,buf,strlen(buf),0);
    char rbuf[64]={0}; int n=recv(sk,rbuf,sizeof rbuf-1,0);
    sock_close(sk);
    return n>0&&!strncmp(rbuf,"YES",3);
}
// Role: Raft-style election: majority or no promotion. A partitioned
// minority can never reach majority, so two owners are impossible.
static int run_election(int shard){
    int term=++my_term[shard];
    vote_term[shard]=term; voted_for[shard]=my_node;
    int votes=1;
    for(int i=0;i<nnodes;i++){
        if(nodes[i].id==my_node) continue;
        if(request_vote(&nodes[i],shard,term)) votes++;
    }
    fprintf(stderr,"election shard %d term %d votes %d/%d\n",shard,term,votes,nnodes);
    return votes>nnodes/2;
}

// ============================================================
// LAYER: OPERATION LOG WITH LSN (like PostgreSQL WAL shipping)
// Every applied write gets a Log Sequence Number and is
// appended to oplog.txt BEFORE the client is answered.
// A returning node asks peers: LOG <last lsn I saw from you>
// and replays only what it missed, in order, instead of
// copying the whole database. Order matters: an INSERT then
// a DELETE in the log ends deleted, never resurrected.
// ============================================================
static unsigned long long my_lsn=0;
static unsigned long long seen_lsn[128];
// Role: load persisted LSN counters at startup.
static void load_lsn(void){
    FILE *f=fopen("lsn.txt","r"); if(!f) return;
    fscanf(f,"%llu",&my_lsn);
    for(int i=0;i<128;i++) if(fscanf(f,"%llu",&seen_lsn[i])!=1) break;
    fclose(f);
}
// Role: persist LSN counters.
static void save_lsn(void){
    FILE *f=fopen("lsn.txt","w"); if(!f) return;
    fprintf(f,"%llu\n",my_lsn);
    for(int i=0;i<128;i++) fprintf(f,"%llu\n",seen_lsn[i]);
    fclose(f);
}
// Role: append one applied write to the oplog with its LSN.
static void oplog_append(const char *sql){
    my_lsn++;
    FILE *f=fopen("oplog.txt","a");
    if(f){ fprintf(f,"%llu %s\n",my_lsn,sql); fclose(f); }
    save_lsn();
}

// Role: route one statement. mode: 0 normal, 1 to owner, 2 replica, 3 promotion.
static void routed_exec(char *sql,int mode){
    if(nnodes<=1||mode==2){
        char kw0[16]=""; sscanf(sql,"%15s",kw0);
        exec_sql(sql,0);
        if(!strcmp(kw0,"INSERT")||!strcmp(kw0,"UPDATE")||!strcmp(kw0,"DELETE"))
            oplog_append(sql);
        return;
    }
    if(mode==3){
        long k; if(shard_key(sql,&k)){
            int shard=((k%nnodes)+nnodes)%nnodes;
            if(promoted[shard]!=my_node&&!run_election(shard)){
                puts("ERR no majority, promotion refused"); return;
            }
            promoted[shard]=my_node;
            fprintf(stderr,"node %d promoted for shard %d\n",my_node,shard);
        }
        mode=1;
    }
    char kw[16]=""; sscanf(sql,"%15s",kw);
    long key;
    if(mode==0&&(!strcmp(kw,"CREATE")||!strcmp(kw,"VACUUM")||!strcmp(kw,"SAVE")
                  ||!strcmp(kw,"PASSWD")||!strcmp(kw,"DROP")||!strcmp(kw,"TOTP"))){
        // PASSWD newpass means "mine": make the id explicit before
        // broadcasting, or every node would change its admin password.
        char bcast[256]; strncpy(bcast,sql,255);
        if(!strcmp(kw,"PASSWD")){
            char a[64]="",b[64]="";
            if(sscanf(sql,"%*s %63s %63s",a,b)==1)
                snprintf(bcast,sizeof bcast,"PASSWD %s %s",current_user,a);
        }
        exec_sql(sql,0);
        if(!strcmp(kw,"TOTP"))
            snprintf(bcast,sizeof bcast,"SETTOTP %s %s",current_user,last_totp_hex);
        FILE *save=db_out; db_out=fopen("NUL","w");
        if(!db_out) db_out=fopen("/dev/null","w");
        if(db_out){
            for(int i=0;i<nnodes;i++) if(nodes[i].id!=my_node) forward_to(&nodes[i],bcast);
            fclose(db_out);
        }
        db_out=save;
        return;
    }
    if(shard_key(sql,&key)){
        int shard=((key%nnodes)+nnodes)%nnodes;
        int owner=promoted[shard]>=0?promoted[shard]:shard;
        int replica=(owner+1)%nnodes;
        int is_write=!strcmp(kw,"INSERT")||!strcmp(kw,"UPDATE")||!strcmp(kw,"DELETE");
        if(owner==my_node){
            exec_sql(sql,0);
            if(is_write) oplog_append(sql);
            if(is_write&&nnodes>1){
                FILE *save=db_out; db_out=fopen("NUL","w");
                if(!db_out) db_out=fopen("/dev/null","w");
                if(db_out){ forward_to_p(&nodes[replica],"REPL",sql); fclose(db_out); }
                db_out=save;
            }
        }else if(!forward_to(&nodes[owner],sql)){
            if(replica==my_node){
                if(promoted[shard]!=my_node&&!run_election(shard)){
                    puts("ERR no majority, promotion refused"); return;
                }
                promoted[shard]=my_node;
                routed_exec(sql,1);
            }else if(!forward_to_p(&nodes[replica],"PROMO",sql))
                puts("ERR owner and replica unreachable");
            else promoted[shard]=replica;
        }
        return;
    }
    if(mode==1){ exec_sql(sql,0); return; }
    exec_sql(sql,0);
    for(int i=0;i<nnodes;i++) if(nodes[i].id!=my_node) forward_to(&nodes[i],sql);
}
// ============================================================
// LAYER: NETWORK SERVER
// One thread per client, one global lock (simple, correct,
// but serial: this is the first bottleneck under real load).
// ============================================================
// ---- TCP server: one thread per client, global lock around exec ----
#ifdef _WIN32
static CRITICAL_SECTION db_lock;
#else
static pthread_mutex_t db_lock=PTHREAD_MUTEX_INITIALIZER;
#endif
static void lock_db(void){
#ifdef _WIN32
    EnterCriticalSection(&db_lock);
#else
    pthread_mutex_lock(&db_lock);
#endif
}
static void unlock_db(void){
#ifdef _WIN32
    LeaveCriticalSection(&db_lock);
#else
    pthread_mutex_unlock(&db_lock);
#endif
}
static int client_counter=0;
// Role: serve one client: line in, SQL executed, reply + END marker.
static void serve_client(sock_t sk){
    FILE *in=NULL,*out=NULL;
#ifdef _WIN32
    int fd=_open_osfhandle((intptr_t)sk,_O_BINARY);
    in=_fdopen(fd,"r"); out=_fdopen(_dup(fd),"w");
#else
    in=fdopen(sk,"r"); out=fdopen(dup(sk),"w");
#endif
    if(!in||!out) return;
    char line[8192];
    { int one=1; setsockopt(sk,IPPROTO_TCP,TCP_NODELAY,(char*)&one,sizeof one); }
    int authed = (nusers==0); int auth_tries=0;
    char my_user[32]=""; int my_admin=0;
    while(fgets(line,sizeof line,in)){
        // peer traffic is trusted cluster-internal, clients must AUTH
        // unwrap signed peer traffic; reject unsigned internal commands
        if(!strncmp(line,"PEER ",5)){
            char *inner=peer_verify(line);
            if(!inner){ lock_db(); db_out=out; puts("ERR bad peer signature");
                        fprintf(out,"END\n"); fflush(out); db_out=stdout; unlock_db(); continue; }
            memmove(line,inner,strlen(inner)+1);
        }else if(cluster_secret[0]&&
                 (!strncmp(line,"FWD ",4)||!strncmp(line,"REPL ",5)||
                  !strncmp(line,"PROMO ",6)||!strncmp(line,"VOTE ",5)||
                  !strncmp(line,"SYNC",4)||!strncmp(line,"DUMP",4)||
                  !strncmp(line,"LOG ",4))){
            lock_db(); db_out=out; puts("ERR peer signature required");
            fprintf(out,"END\n"); fflush(out); db_out=stdout; unlock_db(); continue;
        }
        int internal=!strncmp(line,"FWD ",4)||!strncmp(line,"REPL ",5)||
                     !strncmp(line,"PROMO ",6)||!strncmp(line,"VOTE ",5)||
                     !strncmp(line,"SYNC",4)||!strncmp(line,"DUMP",4)||!strncmp(line,"LOG ",4);
        if(!authed&&!internal){
            char id[32]="",pw[64]="",code[16]="";
            User *u=NULL;
            if(sscanf(line,"AUTH %31s %63s %15s",id,pw,code)>=2) u=check_login(id,pw);
            if(u&&u->has_totp&&!totp_check(u,code)) u=NULL;
            lock_db(); db_out=out;
            if(u){ authed=1; strncpy(my_user,u->id,31); my_admin=u->admin;
                   printf("OK welcome %s\n",u->id); }
            else { puts("ERR bad id or password");
                   if(++auth_tries>=5){ fprintf(out,"END\n"); fflush(out);
                       db_out=stdout; unlock_db(); break; } }
            fprintf(out,"END\n"); fflush(out);
            db_out=stdout; unlock_db();
            continue;
        }
        line[strcspn(line,"\r\n")]=0;
        if(!strcmp(line,"QUIT")) break;
        if(!*line) continue;
        lock_db();
        db_out=out;
        session_id=++client_counter;
        if(authed&&*my_user){ strncpy(current_user,my_user,31); current_admin=my_admin; }
        else { strncpy(current_user,"admin",31); current_admin=1; }
        if(!strncmp(line,"LOG ",4)){
            unsigned long long from=strtoull(line+4,NULL,10);
            FILE *f=fopen("oplog.txt","r");
            if(f){ char el[8192];
                while(fgets(el,sizeof el,f)){
                    unsigned long long l=strtoull(el,NULL,10);
                    if(l>from) fputs(el,out);
                }
                fclose(f);
            }
        }else if(!strcmp(line,"DUMP")){
            int len; char *data=serialize_all(&len);
            fwrite(data,1,len,out); free(data);
            for(int i=0;i<nusers;i++){
                char sh[33],hh[65];
                hex_encode(users[i].salt,16,sh); hex_encode(users[i].hash,32,hh);
                char th[41]; if(users[i].has_totp) hex_encode(users[i].totp,20,th); else strcpy(th,"-");
                fprintf(out,"USER %s %s %s %d %d %s\n",users[i].id,sh,hh,users[i].admin,users[i].ver,th);
            }
            for(int i=0;i<ntombs;i++)
                fprintf(out,"DELUSER %s %d\n",tombs[i].id,tombs[i].ver);
        }else if(!strncmp(line,"VOTE ",5)){
            int shard,cand,term; sscanf(line,"VOTE %d %d %d",&shard,&cand,&term);
            int grant=0;
            if(term>vote_term[shard]||(term==vote_term[shard]&&voted_for[shard]==cand)){
                int owner=promoted[shard]>=0?promoted[shard]:shard;
                if(owner==my_node||!ping_node(&nodes[owner])){
                    grant=1; vote_term[shard]=term; voted_for[shard]=cand;
                }
            }
            fprintf(out,"%s\n",grant?"YES":"NO");
        }else if(!strcmp(line,"SYNC")){
            for(int i=0;i<nnodes;i++) if(promoted[i]>=0)
                fprintf(out,"PROMO %d %d\n",i,promoted[i]);
        }else{
            int mode=!strncmp(line,"PROMO ",6)?3:!strncmp(line,"REPL ",5)?2:!strncmp(line,"FWD ",4)?1:0;
            routed_exec(mode?line+(mode==3?6:5):line,mode);
        }
        fprintf(out,"END\n"); fflush(out);
        db_out=stdout;
        unlock_db();
    }
    fclose(in); fclose(out);
}
#ifdef _WIN32
static DWORD WINAPI client_thread(LPVOID p){ serve_client((sock_t)(intptr_t)p); return 0; }
#else
static void *client_thread(void *p){ serve_client((sock_t)(intptr_t)p); return NULL; }
#endif

// Role: ask peers who got promoted while I was down.
static void sync_promotions(void){
    for(int i=0;i<nnodes;i++){
        if(nodes[i].id==my_node) continue;
        sock_t sk=socket(AF_INET,SOCK_STREAM,0);
        if(sk==INVALID_SOCKET) continue;
        sock_timeout(sk);
        struct sockaddr_in a; memset(&a,0,sizeof a);
        a.sin_family=AF_INET; a.sin_port=htons(nodes[i].port);
        a.sin_addr.s_addr=inet_addr(nodes[i].host);
        if(connect(sk,(struct sockaddr*)&a,sizeof a)!=0){ sock_close(sk); continue; }
        { char sm[512]; if(cluster_secret[0]){ peer_sign("SYNC",sm,sizeof sm); strcat(sm,"\n"); send(sk,sm,strlen(sm),0); }
      else send(sk,"SYNC\n",5,0); }
        char buf[4096]; int n=recv(sk,buf,sizeof buf-1,0);
        if(n>0){ buf[n]=0; char *p=buf; int shard,node;
            while((p=strstr(p,"PROMO "))!=NULL){
                if(sscanf(p,"PROMO %d %d",&shard,&node)==2&&shard<128) promoted[shard]=node;
                p+=6;
            }
        }
        sock_close(sk);
    }
}

// Role: does a row with this first-column value already exist?
static int row_exists(char *insert_sql){
    char tname[32]; if(sscanf(insert_sql,"%*s %*s %31s",tname)!=1) return 1;
    Table *t=find_table(tname); if(!t) return 1;
    char *o=strchr(insert_sql,'('); if(!o) return 1;
    long key=atol(o+1);
    for(int r=0;r<t->nrows;r++){
        Row row; if(row_get(t,r,&row)&&atol(row.v[0])==key) return 1;
    }
    return 0;
}
// Role: catch-up: ask peers for a DUMP, keep only rows whose shard
// I own or replicate, skip rows I already have. This is how a
// returning node learns what it missed while down.
static void sync_data(void){
    if(nnodes<=1) return;
    // First try log shipping: replay only missed operations.
    for(int i=0;i<nnodes;i++){
        if(nodes[i].id==my_node) continue;
        sock_t sk=socket(AF_INET,SOCK_STREAM,0);
        if(sk==INVALID_SOCKET) continue;
        sock_timeout(sk);
        struct sockaddr_in a; memset(&a,0,sizeof a);
        a.sin_family=AF_INET; a.sin_port=htons(nodes[i].port);
        a.sin_addr.s_addr=inet_addr(nodes[i].host);
        if(connect(sk,(struct sockaddr*)&a,sizeof a)!=0){ sock_close(sk); continue; }
        char req[64]; snprintf(req,sizeof req,"LOG %llu",seen_lsn[nodes[i].id]);
        char sm[512];
        if(cluster_secret[0]){ peer_sign(req,sm,sizeof sm); strcat(sm,"\n"); send(sk,sm,strlen(sm),0); }
        else { strcat(req,"\n"); send(sk,req,strlen(req),0); }
        FILE *in=NULL;
#ifdef _WIN32
        in=_fdopen(_open_osfhandle((intptr_t)sk,_O_BINARY),"r");
#else
        in=fdopen(sk,"r");
#endif
        if(!in) continue;
        char line[8192]; int got=0;
        FILE *nullf2=fopen("NUL","w"); if(!nullf2) nullf2=fopen("/dev/null","w");
        while(fgets(line,sizeof line,in)){
            line[strcspn(line,"\r\n")]=0;
            if(!strcmp(line,"END")) break;
            char *sp=strchr(line,' '); if(!sp) continue;
            unsigned long long l=strtoull(line,NULL,10);
            char *sql=sp+1;
            long key;
            if(shard_key(sql,&key)){
                int shard=((key%nnodes)+nnodes)%nnodes;
                int owner=promoted[shard]>=0?promoted[shard]:shard;
                int replica=(owner+1)%nnodes;
                if(owner==my_node||replica==my_node){
                    if(strncmp(sql,"INSERT",6)||!row_exists(sql)){
                        db_out=nullf2; exec_sql(sql,1); db_out=stdout; got++;
                    }
                }
            }
            if(l>seen_lsn[nodes[i].id]) seen_lsn[nodes[i].id]=l;
        }
        fclose(in);
        if(nullf2) fclose(nullf2);
        save_lsn();
        if(got) fprintf(stderr,"log catch-up: %d ops from node %d\n",got,nodes[i].id);
    }

    FILE *nullf=fopen("NUL","w"); if(!nullf) nullf=fopen("/dev/null","w");
    for(int i=0;i<nnodes;i++){
        if(nodes[i].id==my_node) continue;
        sock_t sk=socket(AF_INET,SOCK_STREAM,0);
        if(sk==INVALID_SOCKET) continue;
        sock_timeout(sk);
        struct sockaddr_in a; memset(&a,0,sizeof a);
        a.sin_family=AF_INET; a.sin_port=htons(nodes[i].port);
        a.sin_addr.s_addr=inet_addr(nodes[i].host);
        if(connect(sk,(struct sockaddr*)&a,sizeof a)!=0){ sock_close(sk); continue; }
        { char sm[512]; if(cluster_secret[0]){ peer_sign("DUMP",sm,sizeof sm); strcat(sm,"\n"); send(sk,sm,strlen(sm),0); }
      else send(sk,"DUMP\n",5,0); }
        FILE *in=NULL;
#ifdef _WIN32
        in=_fdopen(_open_osfhandle((intptr_t)sk,_O_BINARY),"r");
#else
        in=fdopen(sk,"r");
#endif
        if(!in) continue;
        char line[1024]; int got=0;
        while(fgets(line,sizeof line,in)){
            line[strcspn(line,"\r\n")]=0;
            if(!strcmp(line,"END")) break;
            if(!strncmp(line,"USER ",5)){
                char id[32],sh[33],hh[65],th[41]="-"; int adm,ver;
                if(sscanf(line,"USER %31s %32s %64s %d %d %40s",id,sh,hh,&adm,&ver,th)>=5){
                    int dead=0;
                    for(int t=0;t<ntombs;t++) if(!strcmp(tombs[t].id,id)&&tombs[t].ver>=ver) dead=1;
                    User *u=find_user(id);
                    if(!dead&&(!u||ver>u->ver)){
                        if(!u){ u=&users[nusers++]; memset(u,0,sizeof *u); strncpy(u->id,id,31); }
                        hex_decode(sh,u->salt,16); hex_decode(hh,u->hash,32);
                        u->admin=adm; u->ver=ver;
                        if(strcmp(th,"-")){ hex_decode(th,u->totp,20); u->has_totp=1; }
                        else u->has_totp=0;
                        save_users(); got++;
                    }
                }
            }else if(!strncmp(line,"DELUSER ",8)){
                char id[32]; int ver;
                if(sscanf(line,"DELUSER %31s %d",id,&ver)==2){
                    User *u=find_user(id);
                    if(u&&ver>=u->ver){
                        int keep=0;
                        for(int t=0;t<nusers;t++) if(strcmp(users[t].id,id)) users[keep++]=users[t];
                        nusers=keep;
                    }
                    int known=0;
                    for(int t=0;t<ntombs;t++) if(!strcmp(tombs[t].id,id)) known=1;
                    if(!known&&ntombs<256){ strncpy(tombs[ntombs].id,id,31); tombs[ntombs].ver=ver; ntombs++; }
                    save_users();
                }
            }else if(!strncmp(line,"CREATE",6)){
                db_out=nullf; exec_sql(line,1); db_out=stdout;
            }else if(!strncmp(line,"INSERT",6)){
                long key; if(!shard_key(line,&key)) continue;
                int shard=((key%nnodes)+nnodes)%nnodes;
                int owner=promoted[shard]>=0?promoted[shard]:shard;
                int replica=(owner+1)%nnodes;
                if(owner!=my_node&&replica!=my_node) continue;
                if(row_exists(line)) continue;
                db_out=nullf; exec_sql(line,1); db_out=stdout;
                got++;
            }
        }
        fclose(in);
        if(got) fprintf(stderr,"catch-up: %d rows from node %d\n",got,nodes[i].id);
    }
    if(nullf) fclose(nullf);
}
// Role: listen forever on port, thread per connection.
static void run_server(int port){
#ifdef _WIN32
    WSADATA w; WSAStartup(MAKEWORD(2,2),&w);
    InitializeCriticalSection(&db_lock);
#endif
    sock_t srv=socket(AF_INET,SOCK_STREAM,0);
    int yes=1; setsockopt(srv,SOL_SOCKET,SO_REUSEADDR,(char*)&yes,sizeof yes);
    struct sockaddr_in a; memset(&a,0,sizeof a);
    a.sin_family=AF_INET; a.sin_port=htons(port); a.sin_addr.s_addr=INADDR_ANY;
    if(bind(srv,(struct sockaddr*)&a,sizeof a)!=0||listen(srv,64)!=0){
        fprintf(stderr,"ERR cannot listen on %d\n",port); return;
    }
    for(int i=0;i<128;i++){ promoted[i]=-1; voted_for[i]=-1; }
    sync_promotions();
    sync_data();
    fprintf(stderr,"minisql node %d/%d listening on %d\n",my_node,nnodes?nnodes:1,port);
    for(;;){
        sock_t c=accept(srv,NULL,NULL);
        if(c==INVALID_SOCKET) continue;
#ifdef _WIN32
        CreateThread(NULL,0,client_thread,(LPVOID)(intptr_t)c,0,NULL);
#else
        pthread_t th; pthread_create(&th,NULL,client_thread,(void*)(intptr_t)c); pthread_detach(th);
#endif
    }
}
// Role: tiny client: type SQL here, it runs on the cluster.
static void run_client(const char *host,int port){
#ifdef _WIN32
    WSADATA w; WSAStartup(MAKEWORD(2,2),&w);
#endif
    sock_t sk=socket(AF_INET,SOCK_STREAM,0);
    struct sockaddr_in a; memset(&a,0,sizeof a);
    a.sin_family=AF_INET; a.sin_port=htons(port); a.sin_addr.s_addr=inet_addr(host);
    if(connect(sk,(struct sockaddr*)&a,sizeof a)!=0){ fprintf(stderr,"ERR connect\n"); return; }
    FILE *in=NULL,*out=NULL;
#ifdef _WIN32
    int fd=_open_osfhandle((intptr_t)sk,_O_BINARY);
    in=_fdopen(fd,"r"); out=_fdopen(_dup(fd),"w");
#else
    in=fdopen(sk,"r"); out=fdopen(dup(sk),"w");
#endif
    char line[1024],rbuf[4096];
    while(fgets(line,sizeof line,stdin)){
        fputs(line,out); fflush(out);
        if(!strncmp(line,"QUIT",4)) break;
        while(fgets(rbuf,sizeof rbuf,in)){
            if(!strcmp(rbuf,"END\n")) break;
            fputs(rbuf,stdout);
        }
        fflush(stdout);
    }
}

int main(int argc,char **argv) {
    db_out=stdout;
    const char *env_key=getenv("MINISQL_KEY");
    if(env_key) set_key(env_key);
    { const char *cs=getenv("MINISQL_CLUSTER_SECRET");
      if(cs) strncpy(cluster_secret,cs,127);
      else fprintf(stderr,"WARNING: MINISQL_CLUSTER_SECRET not set, peer traffic unsigned\n"); }
    load_lsn();
    load_users();
    { const char *aid=getenv("MINISQL_ADMIN_ID"),*apw=getenv("MINISQL_ADMIN_PASS");
      if(aid&&apw&&!find_user(aid)){
          User *u=&users[nusers++]; memset(u,0,sizeof *u);
          strncpy(u->id,aid,31); u->admin=1;
          set_user_password(u,apw); save_users();
      } }
    load_pages();
    recover();
    // modes: --server PORT [--node ID] [--nodes nodes.txt]
    //        --client HOST PORT
    for(int i=1;i<argc;i++){
        if(!strcmp(argv[i],"--node")&&i+1<argc) my_node=atoi(argv[++i]);
        else if(!strcmp(argv[i],"--nodes")&&i+1<argc) load_nodes(argv[++i]);
    }
    for(int i=1;i<argc;i++){
        if(!strcmp(argv[i],"--server")&&i+1<argc){ run_server(atoi(argv[i+1])); return 0; }
        if(!strcmp(argv[i],"--client")&&i+2<argc){ run_client(argv[i+1],atoi(argv[i+2])); return 0; }
    }
    char line[1024];
    while (fgets(line, sizeof line, stdin)) {
        line[strcspn(line, "\r\n")] = 0;
        if (!strcmp(line, "QUIT")) { cache_flush_all(); break; }
        if (*line) routed_exec(line, 0);
    }
    return 0;
}

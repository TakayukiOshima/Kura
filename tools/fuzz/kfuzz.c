/*
 * kfuzz：Kura のサーバをホストで動かす、カバレッジに導かれたファザ（tools/covfuzz.py がビルドする）。
 *
 * - 被験物はサーバの本物のプログラム（Tsurugi が出した LLVM IR）。syscall・rdtsc・cpuid の inline asm だけを
 *   kf_syscall・kf_rdtsc・kf_apic の呼出しに置き換え、clang の -fsanitize-coverage=trace-pc-guard,trace-cmp で計測する。
 * - このファイルが Kura のカーネルの代わりに IPC を再現する：サーバの Recv には、入力から作った要求（パケット・
 *   クライアントの操作・時間の経過）を順に返す。サーバの固定の仮想アドレス（情報ページ・IPC バッファ・共有メモリ）は
 *   同じ位置に mmap する。
 * - 起動の手順（target_setup_event）を終えた時点を写し（fork）、入力ごとに子で続きを動かす。子のカバレッジ
 *   （辺と回数の区分）と比較の値は共有メモリに書かせ、新しい辺に届いた入力をコーパスに加える。
 * - 子が異常終了（パニックの ud2・桁あふれの検査・範囲外の参照）したら不具合として入力を保存する。
 *   1 秒を越えたら止まったとみなす。
 */
#define _GNU_SOURCE
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <signal.h>
#include <errno.h>
#include <time.h>
#include <dirent.h>
#include <fcntl.h>
#include <sys/mman.h>
#include <sys/wait.h>
#include <sys/stat.h>
#include <sys/time.h>
#include <sys/personality.h>
#include "kura_gen.h"
#include "kfuzz.h"

/* ---------------- 共有メモリ（子が書き、親が読む） ---------------- */
#define MAP_SIZE (1 << 16)
#define CMP_N 1024
typedef struct {
    uint32_t n;
    uint64_t a[CMP_N], b[CMP_N];
    uint8_t sz[CMP_N];
} CmpLog;
typedef struct {
    uint8_t cov[MAP_SIZE];
    CmpLog cmp;
    char console[4096];
    uint32_t console_n;
    uint32_t resume_off;     /* 再起動（kf_reboot）のとき、入力のどこから続けるか */
} Shared;
static Shared *SH;
static int in_child = 0;
static uint32_t n_guards = 0;

/* ---------------- 計測のフック（clang が呼ぶ） ---------------- */
void __sanitizer_cov_trace_pc_guard_init(uint32_t *start, uint32_t *stop) {
    if (start == stop || *start) return;
    for (uint32_t *g = start; g < stop; g++) *g = ++n_guards;
}
/* 辺の番号 → 被験物の中の位置（-fsanitize-coverage=pc-table）。カバレッジの報告（-C）に使う */
static const uintptr_t *pc_table; static uint32_t pc_n = 0;
void __sanitizer_cov_pcs_init(const uintptr_t *beg, const uintptr_t *end) {
    if (!pc_table) { pc_table = beg; pc_n = (uint32_t)((end - beg) / 2); }
}
void __sanitizer_cov_trace_pc_guard(uint32_t *g) {
    if (SH) SH->cov[*g & (MAP_SIZE - 1)]++;
}
static inline void cmp_log(uint64_t a, uint64_t b, uint8_t sz) {
    if (!SH || !in_child || a == b) return;
    uint32_t i = SH->cmp.n++ % CMP_N;
    SH->cmp.a[i] = a; SH->cmp.b[i] = b; SH->cmp.sz[i] = sz;
}
void __sanitizer_cov_trace_cmp1(uint8_t a, uint8_t b) { (void)a; (void)b; }
void __sanitizer_cov_trace_cmp2(uint16_t a, uint16_t b) { cmp_log(a, b, 2); }
void __sanitizer_cov_trace_cmp4(uint32_t a, uint32_t b) { cmp_log(a, b, 4); }
void __sanitizer_cov_trace_cmp8(uint64_t a, uint64_t b) { cmp_log(a, b, 8); }
void __sanitizer_cov_trace_const_cmp1(uint8_t a, uint8_t b) { (void)a; (void)b; }
void __sanitizer_cov_trace_const_cmp2(uint16_t a, uint16_t b) { cmp_log(a, b, 2); }
void __sanitizer_cov_trace_const_cmp4(uint32_t a, uint32_t b) { cmp_log(a, b, 4); }
void __sanitizer_cov_trace_const_cmp8(uint64_t a, uint64_t b) { cmp_log(a, b, 8); }
void __sanitizer_cov_trace_switch(uint64_t v, uint64_t *c) {
    uint64_t n = c[0], bits = c[1];
    for (uint64_t i = 0; i < n && i < 64; i++) cmp_log(v, c[2 + i], bits <= 16 ? 2 : bits <= 32 ? 4 : 8);
}
void __sanitizer_cov_trace_div4(uint32_t v) { (void)v; }
void __sanitizer_cov_trace_div8(uint64_t v) { (void)v; }
void __sanitizer_cov_trace_gep(uintptr_t v) { (void)v; }

/* ---------------- 仮想のカーネル ---------------- */
uint64_t kf_clock = 1000000000ull;   /* 仮想の時刻（ナノ秒）。決まった値から始めて、入力の「時間の経過」で進める */
static uint64_t steps = 0;
static int verbose = 0;
static int setup_step = 0;
static int setup_done = 0, forked = 0;
const uint8_t *kf_in_p, *kf_in_end;
static const uint8_t *in_base;
#define in_p kf_in_p
#define in_end kf_in_end
static void fuzz_loop(void);

/* ここで写しを取る（親はファジングを続け、子は入力を持って戻る）。起動の手順の後か、被験物がもっと早く呼んだところ */
void kf_fork_here(void) {
    if (forked) return;
    forked = 1;
    fuzz_loop();
}

/* 被験物が用意しなくてもよいもの（既定は何もしない） */
__attribute__((weak)) void target_run_begin(void) {}
__attribute__((weak)) int target_syscall(Regs *r) { (void)r; return 0; }
__attribute__((weak)) void target_reply(Regs *r) { (void)r; }

/* 機械の再起動：この子を終え、親が同じ写し（起動の途中）から新しい子を作り、入力の続きを渡す（被験物の共有の状態は残る） */
#define REBOOT_EXIT 77
#define MAX_REBOOTS 8
void kf_reboot(void) {
    SH->resume_off = (uint32_t)(in_p - in_base);
    fflush(stderr);
    _exit(REBOOT_EXIT);
}

static void console_put(const char *s, size_t n) {
    if (verbose) fwrite(s, 1, n, stderr);
    if (!SH) return;
    for (size_t i = 0; i < n; i++) SH->console[(SH->console_n++) % sizeof SH->console] = s[i];
}

uint64_t kf_rdtsc(void) { return kf_clock / 4 + steps; }
uint64_t kf_apic(void) { return 0; }
void kf_nop(void) {}

/* -v のとき、渡した要求と返事を見せる（入力の作り方を確かめるため） */
static void trace_reply(const Regs *r) {
    if (verbose > 1) fprintf(stderr, "kfuzz:   -> reply %#llx %#llx %#llx %#llx\n", (unsigned long long)r->rdx,
                             (unsigned long long)r->r8, (unsigned long long)r->r9, (unsigned long long)r->r10);
}

static void deliver(Regs *r, const Event *e) {
    if (verbose > 1) fprintf(stderr, "kfuzz: event badge %#llx label %#llx mr %#llx %#llx %#llx %#llx bytes %u\n",
                             (unsigned long long)e->badge, (unsigned long long)e->label, (unsigned long long)e->mr[0],
                             (unsigned long long)e->mr[1], (unsigned long long)e->mr[2], (unsigned long long)e->mr[3], e->nbytes);
    r->rax = K_OK;
    r->rdi = e->badge;
    r->rsi = (e->len & 0x7f) | ((e->label & 0xfffff) << 12);
    r->rdx = e->mr[0]; r->r8 = e->mr[1]; r->r9 = e->mr[2]; r->r10 = e->mr[3];
    if (e->nbytes) memcpy((void *)(K_IPC_BUFFER_VA + 32), e->bytes, e->nbytes);
}

/* Recv：次の要求を返す（時間の経過なら Timeout） */
static void do_recv(Regs *r, int nonblock) {
    Event e;
    for (;;) {
        memset(&e, 0, sizeof e);
        int have;
        if (!setup_done) {
            have = target_setup_event(setup_step++, &e);
            if (!have) {
                setup_done = 1;
                kf_fork_here();       /* 親はここから戻らない。子は入力を持って戻る */
                continue;
            }
        } else {
            have = target_next_event(&in_p, in_end, &e);
            if (!have) _exit(0);      /* 入力を使い切った：正常終了 */
        }
        if (e.timeout) {
            kf_clock += e.timeout;
            if (nonblock || r->r13 != 0) { r->rax = K_E_TIMEOUT; return; }
            continue;                 /* 期限のない待ちに時間の経過は返さない */
        }
        kf_clock += 20000;            /* 要求ごとに 20 us 進める */
        deliver(r, &e);
        return;
    }
}

void kf_syscall(uint64_t p) {
    Regs *r = (Regs *)p;
    if (++steps > 2000000) { console_put("kfuzz: too many syscalls\n", 25); abort(); }
    if (target_syscall(r)) return;
    switch (r->rax) {
    case K_SYS_DEBUG_PUTC: { char c = (char)r->rdi; console_put(&c, 1); r->rax = K_OK; return; }
    case K_SYS_DEBUG_PUTS: {
        uint64_t n = r->rdi; if (n > 928) n = 928;
        console_put((const char *)(K_IPC_BUFFER_VA + 32), n); r->rax = K_OK; return;
    }
    case K_SYS_DEBUG_TIME: r->rax = K_OK; r->rdx = kf_clock; return;
    case K_SYS_DEBUG_HALT: console_put("kfuzz: server halted\n", 21); abort();
    case K_SYS_YIELD: r->rax = K_OK; return;
    case K_SYS_SEND: case K_SYS_NBSEND: r->rax = K_OK; return;
    case K_SYS_CALL: target_call(r); return;
    case K_SYS_REPLY: trace_reply(r); target_reply(r); r->rax = K_OK; return;
    case K_SYS_RECV: do_recv(r, 0); return;
    case K_SYS_NBRECV: do_recv(r, 1); return;
    case K_SYS_REPLY_RECV: trace_reply(r); target_reply(r); do_recv(r, 0); return;
    default: r->rax = K_E_ILLEGAL_OPERATION; return;
    }
}

/* 固定の仮想アドレスに読み書きできるメモリを置く */
void kf_map(uint64_t va, uint64_t len) {
    void *p = mmap((void *)va, len, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    if (p != (void *)va) { fprintf(stderr, "kfuzz: cannot map %#lx (+%#lx): %s\n", (unsigned long)va, (unsigned long)len, strerror(errno)); exit(2); }
}

/* ---------------- ファザ ---------------- */
#define MAX_IN 16384
typedef struct { uint8_t *d; uint32_t n; uint32_t picks; } Entry;
static Entry *corpus; static uint32_t n_corpus = 0, cap_corpus = 0;
static uint8_t virgin[MAP_SIZE];
static uint64_t rng = 0x2545F4914F6CDD1Dull;
static uint64_t execs = 0, crashes = 0, hangs = 0;
static double t_start, t_limit = 60;
static uint64_t max_execs = 0;
static const char *crash_dir = "crashes", *out_dir = NULL;
static const uint8_t *cur_in; static uint32_t cur_n;
static int child_secs = 1;
static int last_status = 0;      /* 最後の子の終わり方（waitpid の値）。異常終了の報告に使う */
static uint64_t pool_a[4096], pool_b[4096]; static uint8_t pool_sz[4096]; static uint32_t pool_n = 0;

static uint64_t rnd(void) { rng ^= rng << 13; rng ^= rng >> 7; rng ^= rng << 17; return rng; }
static uint32_t rn(uint32_t n) { return n ? (uint32_t)(rnd() % n) : 0; }
static double now_s(void) { struct timespec t; clock_gettime(CLOCK_MONOTONIC, &t); return t.tv_sec + t.tv_nsec / 1e9; }

static uint8_t bucket(uint8_t c) {
    if (c == 0) return 0;
    if (c == 1) return 1; if (c == 2) return 2; if (c == 3) return 4;
    if (c < 8) return 8; if (c < 16) return 16; if (c < 32) return 32; if (c < 128) return 64;
    return 128;
}

static uint32_t edges(void) { uint32_t n = 0; for (int i = 0; i < MAP_SIZE; i++) if (virgin[i]) n++; return n; }

static void save(const char *dir, const char *kind, const uint8_t *d, uint32_t n) {
    mkdir(dir, 0755);
    uint64_t h = 1469598103934665603ull;
    for (uint32_t i = 0; i < n; i++) { h ^= d[i]; h *= 1099511628211ull; }
    char path[512];
    snprintf(path, sizeof path, "%s/%s-%016llx", dir, kind, (unsigned long long)h);
    FILE *f = fopen(path, "wb");
    if (f) { fwrite(d, 1, n, f); fclose(f); }
    if (strcmp(kind, "id")) fprintf(stderr, "kfuzz: %s saved to %s\n", kind, path);
}

static void print_console_tail(void) {
    uint32_t n = SH->console_n, sz = sizeof SH->console;
    uint32_t from = n > 800 ? n - 800 : 0;
    if (n > sz && from < n - sz) from = n - sz;
    fprintf(stderr, "---- server output (last %u bytes) ----\n", n - from);
    for (uint32_t i = from; i < n; i++) fputc(SH->console[i % sz], stderr);
    fprintf(stderr, "\n----\n");
}

/* 1 つの入力を子で動かす。戻り値：0 正常、1 異常終了、2 止まった */
static int run(const uint8_t *d, uint32_t n) {
    memset(SH->cov, 0, sizeof SH->cov);
    SH->cmp.n = 0;
    SH->console_n = 0;
    cur_in = d; cur_n = n;
    target_run_begin();
    uint32_t off = 0;
    for (int boot = 0; ; boot++) {
        fflush(stderr);
        pid_t pid = fork();
        if (pid < 0) { perror("fork"); exit(2); }
        if (pid == 0) {
            in_child = 1;
            in_base = d; in_p = d + off; in_end = d + n;
            struct itimerval it = { {0, 0}, {child_secs, 0} };
            setitimer(ITIMER_REAL, &it, NULL);
            return -1;   /* 呼び出し元（fuzz_loop の子の側）が戻る */
        }
        int st;
        while (waitpid(pid, &st, 0) < 0 && errno == EINTR) {}
        last_status = st;
        if (WIFSIGNALED(st)) { execs++; return WTERMSIG(st) == SIGALRM ? 2 : 1; }
        /* 再起動：同じ写しから次の子を作り、入力の続きから動かす */
        if (WIFEXITED(st) && WEXITSTATUS(st) == REBOOT_EXIT && boot < MAX_REBOOTS && SH->resume_off <= n) { off = SH->resume_off; continue; }
        execs++;
        /* 0 以外で終わった（Tsurugi のホストの実行時のパニックは exit する）も異常終了 */
        if (WIFEXITED(st) && WEXITSTATUS(st) != 0 && WEXITSTATUS(st) != REBOOT_EXIT) return 1;
        return 0;
    }
}

static int has_new(void) {
    int nw = 0;
    for (int i = 0; i < MAP_SIZE; i++) {
        uint8_t c = SH->cov[i];
        if (!c) continue;
        uint8_t b = bucket(c);
        if ((virgin[i] | b) != virgin[i]) { virgin[i] |= b; nw = 1; }
    }
    return nw;
}

static void take_cmps(void) {
    uint32_t n = SH->cmp.n < CMP_N ? SH->cmp.n : CMP_N;
    for (uint32_t i = 0; i < n; i++) {
        uint32_t j = pool_n++ % 4096;
        pool_a[j] = SH->cmp.a[i]; pool_b[j] = SH->cmp.b[i]; pool_sz[j] = SH->cmp.sz[i];
    }
}

static void add(const uint8_t *d, uint32_t n) {
    if (n_corpus == cap_corpus) { cap_corpus = cap_corpus ? cap_corpus * 2 : 256; corpus = realloc(corpus, cap_corpus * sizeof *corpus); }
    corpus[n_corpus].d = malloc(n ? n : 1); memcpy(corpus[n_corpus].d, d, n);
    corpus[n_corpus].n = n; corpus[n_corpus].picks = 0;
    n_corpus++;
    if (out_dir) save(out_dir, "id", d, n);
}

/* 結果を調べる（子から戻った後の親で） */
static void judge(int res, const uint8_t *d, uint32_t n, int seed) {
    if (res == 1) {
        crashes++;
        fprintf(stderr, "kfuzz: CRASH (input of %u bytes, %s %d)\n", n, WIFSIGNALED(last_status) ? "signal" : "exit status",
                WIFSIGNALED(last_status) ? WTERMSIG(last_status) : WEXITSTATUS(last_status));
        print_console_tail();
        save(crash_dir, "crash", d, n);
        return;
    }
    if (res == 2) {
        /* 1 秒を越えた：機械が混んでいただけかもしれないので、10 秒の制限でもう一度動かして確かめる */
        child_secs = 10;
        int again = run(d, n);
        child_secs = 1;
        if (again < 0) return;   /* 子（呼び出し元へ戻る経路は run の子と同じ）。実際には fuzz_loop の中で処理する */
        if (again == 2) { hangs++; fprintf(stderr, "kfuzz: HANG (input of %u bytes)\n", n); print_console_tail(); save(crash_dir, "hang", d, n); return; }
        if (again == 1) { judge(1, d, n, seed); return; }
        res = 0;
    }
    take_cmps();
    if (has_new() || seed) add(d, n);
}

static const uint64_t interesting[] = { 0, 1, 2, 7, 8, 16, 32, 64, 100, 127, 128, 255, 256, 512, 1000, 1024, 1460, 1500, 1514, 4096,
    32767, 32768, 65535, 65536, 0x7fffffff, 0x80000000ull, 0xffffffffull, 0xffffffffffffffffull };

static uint32_t mutate(uint8_t *b, uint32_t n) {
    int ops = 1 << rn(5);
    for (int k = 0; k < ops; k++) {
        if (n == 0) { b[0] = (uint8_t)rnd(); n = 1; }
        switch (rn(14)) {
        case 0: b[rn(n)] ^= 1 << rn(8); break;
        case 1: b[rn(n)] = (uint8_t)rnd(); break;
        case 2: b[rn(n)] += (uint8_t)(rn(35) - 17); break;
        case 3: { if (n < 2) break; uint32_t o = rn(n - 1); uint16_t v = (uint16_t)interesting[rn(sizeof interesting / 8)]; if (rn(2)) v = (uint16_t)((v >> 8) | (v << 8)); memcpy(b + o, &v, 2); break; }
        case 4: { if (n < 4) break; uint32_t o = rn(n - 3); uint32_t v = (uint32_t)interesting[rn(sizeof interesting / 8)]; if (rn(2)) v = __builtin_bswap32(v); memcpy(b + o, &v, 4); break; }
        case 5: { /* 削除 */ if (n < 2) break; uint32_t o = rn(n), l = 1 + rn(n - o < 64 ? n - o : 64); memmove(b + o, b + o + l, n - o - l); n -= l; break; }
        case 6: { /* 複製して挿入 */ uint32_t l = 1 + rn(n < 64 ? n : 64); if (n + l > MAX_IN) break; uint32_t from = rn(n - l + 1), o = rn(n + 1); uint8_t tmp[64]; memcpy(tmp, b + from, l); memmove(b + o + l, b + o, n - o); memcpy(b + o, tmp, l); n += l; break; }
        case 7: { /* 乱数のバイトを挿入 */ uint32_t l = 1 + rn(16); if (n + l > MAX_IN) break; uint32_t o = rn(n + 1); memmove(b + o + l, b + o, n - o); for (uint32_t i = 0; i < l; i++) b[o + i] = (uint8_t)rnd(); n += l; break; }
        case 8: case 9: case 10: { /* 比較の値で置き換える（入力の中の片方を探してもう片方に。なければ適当な位置に） */
            if (!pool_n) break;
            uint32_t j = rn(pool_n < 4096 ? pool_n : 4096);
            uint64_t a = pool_a[j], v = pool_b[j]; uint8_t sz = pool_sz[j];
            if (rn(2)) { uint64_t t = a; a = v; v = t; }
            if (rn(4) == 0) v += rn(3) - 1;
            int be = rn(2);
            uint64_t ae = a, ve = v;
            if (be) { ae = sz == 2 ? __builtin_bswap16((uint16_t)a) : sz == 4 ? __builtin_bswap32((uint32_t)a) : __builtin_bswap64(a);
                      ve = sz == 2 ? __builtin_bswap16((uint16_t)v) : sz == 4 ? __builtin_bswap32((uint32_t)v) : __builtin_bswap64(v); }
            if (n < sz) break;
            uint32_t start = rn(n), o = n;
            for (uint32_t i = 0; i + sz <= n; i++) { uint32_t q = (start + i) % (n - sz + 1); if (!memcmp(b + q, &ae, sz)) { o = q; break; } }
            if (o == n) o = rn(n - sz + 1);
            memcpy(b + o, &ve, sz);
            break;
        }
        case 11: { /* 別の入力と継ぎ合わせる */
            if (n_corpus < 2) break;
            Entry *e = &corpus[rn(n_corpus)];
            uint32_t cut = rn(n + 1), from = rn(e->n + 1), l = e->n - from;
            if (cut + l > MAX_IN) l = MAX_IN - cut;
            memcpy(b + cut, e->d + from, l); n = cut + l;
            break;
        }
        case 12: { /* 別の入力の一部を差し込む */
            if (n_corpus < 1) break;
            Entry *e = &corpus[rn(n_corpus)];
            if (!e->n) break;
            uint32_t from = rn(e->n), l = 1 + rn(e->n - from < 256 ? e->n - from : 256);
            if (n + l > MAX_IN) break;
            uint32_t o = rn(n + 1); memmove(b + o + l, b + o, n - o); memcpy(b + o, e->d + from, l); n += l;
            break;
        }
        case 13: { /* 値を足し引きする（16・32 ビット、両方のバイト順） */
            if (n < 4) break; uint32_t o = rn(n - 3); uint32_t v; memcpy(&v, b + o, 4);
            int d = (int)rn(64) - 32;
            if (rn(2)) v = __builtin_bswap32(__builtin_bswap32(v) + d); else v += d;
            memcpy(b + o, &v, 4); break;
        }
        }
    }
    return n;
}

static void stats(const char *tag) {
    double t = now_s() - t_start;
    fprintf(stderr, "kfuzz[%s]: %.0fs, %llu execs (%.0f/s), corpus %u, edges %u of %u, crashes %llu, hangs %llu\n",
            tag, t, (unsigned long long)execs, execs / (t > 0 ? t : 1), n_corpus, edges(), n_guards, (unsigned long long)crashes, (unsigned long long)hangs);
}

static char **seed_paths; static int n_seed_paths = 0;
static const char *repro = NULL, *cover_out = NULL;

static int load_file(const char *path, uint8_t *buf, uint32_t *n) {
    FILE *f = fopen(path, "rb");
    if (!f) return 0;
    *n = (uint32_t)fread(buf, 1, MAX_IN, f);
    fclose(f);
    return 1;
}

static void fuzz_loop(void) {
    static uint8_t buf[MAX_IN + 1024];
    uint32_t n;
    if (cover_out) {
        /* カバレッジの報告：種のディレクトリの入力を全部動かし、届いた辺と届かなかった辺の位置を書く（1 行に「1/0 位置」） */
        static uint8_t seen[MAP_SIZE];
        for (int sd = 0; sd < n_seed_paths; sd++) {
            DIR *dir = opendir(seed_paths[sd]);
            if (!dir) continue;
            struct dirent *de;
            while ((de = readdir(dir))) {
                if (de->d_name[0] == '.') continue;
                char path[1024]; snprintf(path, sizeof path, "%s/%s", seed_paths[sd], de->d_name);
                if (!load_file(path, buf, &n)) continue;
                int r = run(buf, n);
                if (r < 0) return;
                for (int i = 0; i < MAP_SIZE; i++) if (SH->cov[i]) seen[i] = 1;
            }
            closedir(dir);
        }
        FILE *f = fopen(cover_out, "w");
        if (!f) { perror(cover_out); exit(2); }
        for (uint32_t i = 0; i < pc_n && i + 1 < MAP_SIZE; i++)
            fprintf(f, "%d 0x%lx\n", seen[i + 1], (unsigned long)pc_table[2 * i]);
        fclose(f);
        exit(0);
    }
    if (repro) {
        if (!load_file(repro, buf, &n)) { fprintf(stderr, "kfuzz: cannot read %s\n", repro); exit(2); }
        if (!verbose) verbose = 1;
        int r = run(buf, n);
        if (r < 0) return;
        fprintf(stderr, "\nkfuzz: %s: %s", repro, r == 0 ? "ok" : r == 1 ? "CRASH" : "HANG");
        if (r == 1) fprintf(stderr, " (%s %d)", WIFSIGNALED(last_status) ? "signal" : "exit status",
                            WIFSIGNALED(last_status) ? WTERMSIG(last_status) : WEXITSTATUS(last_status));
        fprintf(stderr, "\n");
        if (r) print_console_tail();
        exit(r ? 1 : 0);
    }
    t_start = now_s();
    /* 種：ディレクトリの中のファイル（なければ空の入力） */
    for (int s = 0; s < n_seed_paths; s++) {
        DIR *dir = opendir(seed_paths[s]);
        if (!dir) continue;
        struct dirent *de;
        while ((de = readdir(dir))) {
            if (de->d_name[0] == '.') continue;
            char path[1024]; snprintf(path, sizeof path, "%s/%s", seed_paths[s], de->d_name);
            if (!load_file(path, buf, &n)) continue;
            int r = run(buf, n);
            if (r < 0) return;
            judge(r, buf, n, 1);
            if (in_child) return;
        }
        closedir(dir);
    }
    if (!n_corpus) { int r = run(buf, 0); if (r < 0) return; judge(r, buf, 0, 1); if (in_child) return; }
    stats("seeds");
    double last = now_s();
    while ((now_s() - t_start < t_limit) && (!max_execs || execs < max_execs)) {
        /* 新しいものと小さいものを選びやすく */
        uint32_t i = rn(4) == 0 ? n_corpus - 1 - rn(n_corpus < 16 ? n_corpus : 16) : rn(n_corpus);
        Entry *e = &corpus[i];
        e->picks++;
        memcpy(buf, e->d, e->n);
        n = mutate(buf, e->n);
        int r = run(buf, n);
        if (r < 0) return;
        judge(r, buf, n, 0);
        if (in_child) return;
        if (now_s() - last > 10) { stats("run"); last = now_s(); }
    }
    stats("done");
    exit(crashes || hangs ? 1 : 0);
}

static void usage(const char *a0) {
    fprintf(stderr, "usage: %s [-t seconds] [-n execs] [-s seed] [-o corpus_out] [-c crash_dir] [-r input] [-C coverage_out] [-v] seed_dir...\n", a0);
    exit(2);
}

int main(int argc, char **argv) {
    /* 固定の仮想アドレス（0x7FF9_0000_0000〜）が Linux のスタックやライブラリと重ならないように、配置の乱数化を切って起動し直す */
    if (!(personality(0xffffffff) & ADDR_NO_RANDOMIZE)) {
        personality(ADDR_NO_RANDOMIZE);
        execv("/proc/self/exe", argv);
    }
    int opt;
    while ((opt = getopt(argc, argv, "t:n:s:o:c:r:C:v")) != -1) {
        switch (opt) {
        case 't': t_limit = atof(optarg); break;
        case 'n': max_execs = strtoull(optarg, 0, 0); break;
        case 's': rng = strtoull(optarg, 0, 0) * 0x9E3779B97F4A7C15ull | 1; break;
        case 'o': out_dir = optarg; break;
        case 'c': crash_dir = optarg; break;
        case 'r': repro = optarg; break;
        case 'C': cover_out = optarg; break;
        case 'v': verbose++; break;
        default: usage(argv[0]);
        }
    }
    seed_paths = argv + optind; n_seed_paths = argc - optind;
    SH = mmap(NULL, sizeof *SH, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (SH == MAP_FAILED) { perror("mmap"); return 2; }
    kf_map(K_IPC_BUFFER_VA, 0x1000);
    kf_map(K_INFO_VA, 0x1000);
    ServerInfo *inf = (ServerInfo *)K_INFO_VA;
    inf->magic = K_INFO_MAGIC;
    inf->cores = 1;
    target_init(inf);
    int saved_verbose = verbose;
    if (!repro) verbose = verbose > 1; else if (!verbose) verbose = 1;
    kura_server_start(K_INFO_VA);
    verbose = saved_verbose;
    fprintf(stderr, "kfuzz: the server returned from _start\n");
    return 2;
}

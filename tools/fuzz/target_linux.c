/*
 * kfuzz の被験物：Linux 互換レイヤ（compat/linux）。
 *
 * 互換レイヤはアプリと同じアドレス空間で動き、アプリのメモリ（ELF・brk・mmap・スタック）を自分でマップして直に読み書きする。
 * ここでカーネルの代わりをする：Untyped からの作成は成功させ、Frame のマップは同じ仮想アドレスに mmap する
 * （外したときは中身を取っておき、マップし直したら戻す。fork の写しをまたいでも子どうしで混ざらない）。
 * TCB の操作でアプリのスレッド（badge = 番号 + 1）を数え、そのレジスタを覚える。initrd には小さな静的 ELF を置く。
 * ファイル・ネットワーク・鍵のサーバへの Call には、入力で決めた結果（エラー・値）で、要求の大きさを越えない返事をする。
 * 写しは互換レイヤがアプリのスレッドを作り、最初の syscall を待つところで取る。
 *
 * 入力の形（先頭のバイト op の下位 3 ビットが種類）
 *   0〜2  アプリの syscall：スレッド（1）、番号（2）、引数 6 つ（各：種類 1 バイト + 値 2 バイト）
 *         引数の種類（下位 3 ビット）：0 値、1 作業領域（スタックの中）+ 値、2 −値、3 大きな値の表、4 mmap の領域 + 値、
 *         5 ELF のデータ + 値、6 値 × 4096、7 値 | 値 << 16 | 値 << 32
 *   3     アプリのメモリへの書込み：作業領域の位置（2）、長さ（1）、内容
 *   4     時間の経過（1 バイト × 1 ms）
 *   5     例外：スレッド（1）、種類（1：ページ・一般保護・無効命令・0 除算）、アドレス（引数と同じ 3 バイト）、エラー（1）
 *   6     サーバの返事を変える：結果（1：表の何番目か）、値（2）
 *   7     サービスの問い合わせ：種類（1：偶数なら状態、奇数ならシグナル）、シグナル番号（1）
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <sys/mman.h>
#include "kfuzz.h"

#define ELF_BASE   0x20000000ull
#define STACK_TOP  0x00007FF000000000ull
#define SCRATCH    (STACK_TOP - 0x80000)
#define MMAP_BASE  0x0000001000000000ull

/* ---------------- Frame とマップ ---------------- */
#define NSLOT 4096
enum { O_NONE, O_FRAME, O_OTHER };
typedef struct {
    uint8_t kind;
    uint8_t mapped;
    uint8_t perm;
    uint64_t va;
    uint8_t *save;        /* 外している間の中身（なければゼロ） */
    uint64_t badge;       /* Mint した Endpoint の badge */
    uint64_t thread;      /* TCB なら、スレッド番号 + 1 */
} Slot;
static Slot slots[NSLOT];

#define NTHR 64
typedef struct {
    int alive, busy;
    uint64_t reply;       /* 待っている syscall の Reply の cptr */
    uint64_t regs[18];
} Thr;
static Thr thr[NTHR];

/* サーバの返事（入力の op 6 で変える） */
static const uint64_t ERRS[] = { K_OK, K_OK, K_OK, K_E_INVALID_ARGUMENT, K_E_FAILED_LOOKUP, K_E_PERMISSION_DENIED,
                                 K_E_TIMEOUT, K_E_DELETE_FIRST, K_E_NOT_ENOUGH_MEMORY, K_E_RANGE, K_E_INVALID_CAPABILITY,
                                 K_E_ILLEGAL_OPERATION, K_E_TRUNCATED_MESSAGE };
static uint64_t srv_err = K_OK, srv_val = 64;
static int svc_pending = 0; static uint64_t svc_label, svc_sig;
static int started = 0;

static int prot_of(uint64_t perm) { return perm == K_MAP_RW ? PROT_READ | PROT_WRITE : perm == K_MAP_RX ? PROT_READ | PROT_EXEC : PROT_READ; }

static Slot *va_slot(uint64_t va) {
    for (int i = 0; i < NSLOT; i++) if (slots[i].kind == O_FRAME && slots[i].mapped && slots[i].va == va) return &slots[i];
    return NULL;
}
static int va_mapped(uint64_t va) { return va_slot(va) != NULL; }

static uint64_t frame_map(uint64_t s, uint64_t va, uint64_t perm) {
    if (s >= NSLOT || slots[s].kind != O_FRAME) return K_E_INVALID_CAPABILITY;
    Slot *f = &slots[s];
    if (f->mapped || (va & 0xFFF) || va == 0 || va >= 0x800000000000ull) return K_E_INVALID_ARGUMENT;
    if (va_mapped(va)) return K_E_DELETE_FIRST;
    void *p = mmap((void *)va, 4096, PROT_READ | PROT_WRITE, MAP_PRIVATE | MAP_ANONYMOUS | MAP_FIXED_NOREPLACE, -1, 0);
    /* ホストのプログラム（0x400000 など）と重なる位置：実機の「その位置はもう使われている」と同じに扱う */
    if (p != (void *)va) { if (p != MAP_FAILED) munmap(p, 4096); return K_E_DELETE_FIRST; }
    if (f->save) memcpy(p, f->save, 4096);
    mprotect(p, 4096, prot_of(perm));
    f->mapped = 1; f->va = va; f->perm = (uint8_t)perm;
    return K_OK;
}

static void frame_unmap(uint64_t s) {
    if (s >= NSLOT || slots[s].kind != O_FRAME || !slots[s].mapped) return;
    Slot *f = &slots[s];
    if (!f->save) f->save = malloc(4096);
    mprotect((void *)f->va, 4096, PROT_READ);
    memcpy(f->save, (void *)f->va, 4096);
    munmap((void *)f->va, 4096);
    f->mapped = 0;
}

static void slot_delete(uint64_t s) {
    if (s >= NSLOT) return;
    frame_unmap(s);
    free(slots[s].save);
    memset(&slots[s], 0, sizeof slots[s]);
}

/* ---------------- 情報ページと initrd ---------------- */
static void put64(uint8_t *p, uint64_t v) { memcpy(p, &v, 8); }
static void put32(uint8_t *p, uint32_t v) { memcpy(p, &v, 4); }
static void put16(uint8_t *p, uint16_t v) { memcpy(p, &v, 2); }

/* 小さな静的 ELF：読取・実行の 1 ページと、読み書きの 3 ページ（後ろはゼロ） */
static size_t make_elf(uint8_t *e) {
    memset(e, 0, 0x1100);
    e[0] = 0x7f; e[1] = 'E'; e[2] = 'L'; e[3] = 'F'; e[4] = 2; e[5] = 1; e[6] = 1;
    put16(e + 16, 2); put16(e + 18, 62); put32(e + 20, 1);
    put64(e + 24, ELF_BASE + 0x100); put64(e + 32, 64);
    put16(e + 52, 64); put16(e + 54, 56); put16(e + 56, 2); put16(e + 58, 64);
    uint8_t *p = e + 64;
    put32(p, 1); put32(p + 4, 5); put64(p + 8, 0); put64(p + 16, ELF_BASE); put64(p + 24, ELF_BASE);
    put64(p + 32, 0x200); put64(p + 40, 0x200); put64(p + 48, 0x1000);
    p += 56;
    put32(p, 1); put32(p + 4, 6); put64(p + 8, 0x1000); put64(p + 16, ELF_BASE + 0x1000); put64(p + 24, ELF_BASE + 0x1000);
    put64(p + 32, 0x100); put64(p + 40, 0x3000); put64(p + 48, 0x1000);
    memcpy(e + 0x1000, "/data/f\0/data\0/\0hello\0", 23);
    return 0x1100;
}

void target_init(ServerInfo *inf) {
    static uint8_t img[0x2000];
    uint8_t *elf = img + 0x100;
    size_t n = make_elf(elf);
    put64(img, 0x44524E494152554Bull);
    put32(img + 8, 1);
    memcpy(img + 16, "app", 3);
    put64(img + 16 + 48, 0x100);
    put64(img + 16 + 56, n);
    kf_map(K_INITRD_VA, sizeof img);
    memcpy((void *)K_INITRD_VA, img, sizeof img);
    inf->initrd_len = 0x100 + n;
    inf->policy_caps = 3;
    memcpy(inf->linux_app, "app", 3);
}

int target_setup_event(int step, Event *e) { (void)step; (void)e; return 0; }
int target_next_event(const uint8_t **p, const uint8_t *end, Event *e) { (void)p; (void)end; (void)e; return 0; }

/* ---------------- 入力 ---------------- */
static uint32_t rd(int n) {
    uint32_t v = 0;
    for (int i = 0; i < n; i++) { v |= (uint32_t)(kf_in_p < kf_in_end ? *kf_in_p : 0) << (8 * i); if (kf_in_p < kf_in_end) kf_in_p++; }
    return v;
}

static const uint64_t BIG[8] = { 0xFFFFFFFFFFFFFFFFull, 0x8000000000000000ull, 0x7FFFFFFFFFFFull, 0x100000000ull,
                                 0xFFFFFFFFull, 0x7FFFFFFFF000ull, STACK_TOP - 8, 0x7FFFFFFFFFFFFFFFull };
static uint64_t arg(void) {
    uint32_t k = rd(1), v = rd(2);
    switch (k & 7) {
    case 0: return v;
    case 1: return SCRATCH + v;
    case 2: return (uint64_t)-(int64_t)v;
    case 3: return BIG[v & 7];
    case 4: return MMAP_BASE + v;
    case 5: return ELF_BASE + 0x1000 + v;
    case 6: return (uint64_t)v << 12;
    default: return v | ((uint64_t)v << 16) | ((uint64_t)v << 32);
    }
}

/* 動いていて、syscall を待たせていないスレッド（k 番目） */
static int pick(uint32_t k) {
    int c[NTHR], n = 0;
    for (int i = 0; i < NTHR; i++) if (thr[i].alive && !thr[i].busy) c[n++] = i;
    return n ? c[k % n] : -1;
}

static void deliver_fault(Regs *r, int t, uint64_t label, const uint64_t *mr, int nmr) {
    r->rax = K_OK;
    r->rdi = (uint64_t)t + 1;
    r->rsi = (uint64_t)nmr | ((label & 0xfffff) << 12);
    uint64_t *buf = (uint64_t *)K_IPC_BUFFER_VA;
    r->rdx = mr[0]; r->r8 = mr[1]; r->r9 = mr[2]; r->r10 = mr[3];
    for (int i = 4; i < nmr; i++) buf[i] = mr[i];
    thr[t].busy = 1;
    thr[t].reply = r->r12;
    kf_clock += 20000;
}

/* 互換レイヤの Endpoint での Recv：入力の次の出来事 */
static void app_event(Regs *r) {
    int can = r->r12 != 0;   /* Reply がなければ、アプリのフォールトは受けられない（入力の他の項目は進める） */
    for (;;) {
        if (kf_in_p >= kf_in_end) _exit(0);
        uint8_t op = (uint8_t)rd(1);
        switch (op & 7) {
        case 0: case 1: case 2: {
            uint32_t k = rd(1);
            uint64_t mr[7];
            mr[0] = rd(2) % 512;
            for (int i = 1; i < 7; i++) mr[i] = arg();
            int t = pick(k);
            if (t < 0 || !can) continue;
            deliver_fault(r, t, K_L_FAULT_SYSCALL, mr, 7);
            return;
        }
        case 3: {
            uint32_t off = rd(2), n = rd(1);
            for (uint32_t i = 0; i < n; i++) {
                uint8_t b = (uint8_t)rd(1);
                uint64_t a = SCRATCH + ((off + i) & 0xFFFF);
                Slot *f = va_slot(a & ~0xFFFull);
                if (f && f->perm == K_MAP_RW) *(volatile uint8_t *)a = b;   /* アプリが書けるページだけ */
            }
            continue;
        }
        case 4:
            kf_clock += (rd(1) + 1) * 1000000ull;
            r->rax = K_E_TIMEOUT;
            return;
        case 5: {
            static const uint64_t L[4] = { K_L_FAULT_PAGE, K_L_FAULT_GP, 0xF03, K_L_FAULT_DIVIDE };
            uint32_t k = rd(1), kind = rd(1);
            uint64_t mr[4] = { arg(), rd(1), 0, 0 };
            int t = pick(k);
            if (t < 0 || !can) continue;
            mr[2] = thr[t].regs[0];
            deliver_fault(r, t, L[kind & 3], mr, 3);
            return;
        }
        case 6:
            srv_err = ERRS[rd(1) % (sizeof ERRS / sizeof ERRS[0])];
            srv_val = rd(2);
            continue;
        default:
            svc_label = (rd(1) & 1) ? K_LINUX_SIGNAL : K_LINUX_STATUS;
            svc_sig = rd(1);
            svc_pending = 1;
            r->rax = K_E_TIMEOUT;
            return;
        }
    }
}

int target_syscall(Regs *r) {
    switch (r->rax) {
    case K_SYS_NBRECV:
        if (r->rdi == K_S_SERVICE && svc_pending) {
            svc_pending = 0;
            r->rax = K_OK; r->rdi = 0; r->rsi = 1 | (svc_label << 12); r->rdx = svc_sig;
        } else {
            r->rax = K_E_TIMEOUT;
        }
        return 1;
    case K_SYS_RECV:
        if (!started) { started = 1; kf_fork_here(); }
        app_event(r);
        return 1;
    case K_SYS_REPLY:
        for (int i = 0; i < NTHR; i++) if (thr[i].busy && thr[i].reply == r->r12) { thr[i].busy = 0; break; }
        r->rax = K_OK;
        return 1;
    }
    return 0;
}

/* ---------------- Call：カーネルのオブジェクトとサーバ ---------------- */
static uint64_t mr(Regs *r, int i) {
    switch (i) { case 0: return r->rdx; case 1: return r->r8; case 2: return r->r9; case 3: return r->r10; }
    return ((uint64_t *)K_IPC_BUFFER_VA)[i];
}
static uint64_t min(uint64_t a, uint64_t b) { return a < b ? a : b; }

static void server_call(Regs *r, uint64_t label) {
    uint64_t v = srv_val, m1 = v, m2 = v * 3, m3 = 1;
    switch (label) {
    case K_FS_READ: m1 = r->r8 >= 65536 ? 0 : min(v, r->r10); break;   /* ファイルは 64 KiB で終わる */
    case K_FS_WRITE: m1 = min(v, r->r9); break;
    case K_NET_RECV: case K_NET_SEND: m1 = min(v, r->r8); break;
    case K_NET_RECVFROM: case K_NET_RECVFROM6: case K_NET_SENDTO: case K_NET_SENDTO6:
        m1 = min(v & 0xFFFF, r->r8 & 0xFFFF) | ((v & 0xFF) << 16) | ((v & 0x100) << 24); break;
    case K_KEYS_RANDOM: m1 = min(v, r->rdx); break;
    case K_FS_READDIR: m1 = v % 64; m3 = (v & 1) + 1; break;
    case K_FS_OPEN: m3 = (v & 0x100) ? 2 : 1; break;
    }
    /* 読み出しのバイト列（IPC バッファの MR4 から） */
    uint8_t *b = (uint8_t *)(K_IPC_BUFFER_VA + 32);
    for (int i = 0; i < 920; i++) b[i] = (uint8_t)(v + i * 7);
    r->rax = K_OK;
    r->rdx = srv_err; r->r8 = m1; r->r9 = m2; r->r10 = m3;
    /* 返事の長さ（タグ）は 4。FS_OPEN はときどき署名済み initrd のファイルとして長さ 5（MR4 = initrd の中の位置 + 1）で答える */
    r->rsi = 4;
    if (label == K_FS_OPEN && (v & 0x200)) { ((uint64_t *)K_IPC_BUFFER_VA)[4] = 1 + ((v >> 12) & 0xFF); r->rsi = 5; }
}

void target_call(Regs *r) {
    uint64_t label = (r->rsi >> 12) & 0xfffff, c = r->rdi;
    if (c >= K_S_POLICY_CAPS && c < K_S_POLICY_CAPS + 3) { server_call(r, label); return; }
    /* 引数（MR）を読んでから返事（RAX = 結果。MR は送ったまま）を書く */
    uint64_t m0 = mr(r, 0), m1 = mr(r, 1), m2 = mr(r, 2), m3 = mr(r, 3);
    r->rax = K_OK;
    switch (label) {
    case K_L_UNTYPED_RETYPE: {
        uint64_t t = m0, s = m2;
        if (s >= NSLOT) { r->rax = K_E_RANGE; return; }
        slot_delete(s);
        slots[s].kind = t == K_OBJ_FRAME ? O_FRAME : O_OTHER;
        return;
    }
    case K_L_CNODE_DELETE: slot_delete(m0); return;
    case K_L_CNODE_MINT: if (m0 < NSLOT) slots[m0].badge = m3; return;
    case K_L_FRAME_MAP: r->rax = frame_map(c, m0, m1); return;
    case K_L_FRAME_UNMAP: frame_unmap(c); return;
    case K_L_TCB_CONFIGURE:
        if (c < NSLOT && m0 < NSLOT) slots[c].thread = slots[m0].badge;
        return;
    case K_L_TCB_WRITE_REGISTERS: {
        uint64_t b = c < NSLOT ? slots[c].thread : 0;
        if (b == 0 || b > NTHR) return;
        Thr *t = &thr[b - 1];
        for (int i = 0; i < 18; i++) t->regs[i] = mr(r, i + 1);
        if (m0 & 1) { t->alive = 1; t->busy = 0; }
        return;
    }
    case K_L_TCB_READ_REGISTERS: {
        uint64_t b = c < NSLOT ? slots[c].thread : 0;
        if (b == 0 || b > NTHR) { r->rax = K_E_INVALID_CAPABILITY; return; }
        Thr *t = &thr[b - 1];
        r->rdx = t->regs[0]; r->r8 = t->regs[1]; r->r9 = t->regs[2]; r->r10 = t->regs[3];
        for (int i = 4; i < 18; i++) ((uint64_t *)K_IPC_BUFFER_VA)[i] = t->regs[i];
        return;
    }
    case K_L_TCB_RESUME_SUSPEND: {
        uint64_t b = c < NSLOT ? slots[c].thread : 0;
        if (b && b <= NTHR) {
            if (m0 == 1) { thr[b - 1].alive = 0; thr[b - 1].busy = 0; } else thr[b - 1].alive = 1;
        }
        return;
    }
    default:
        return;   /* 優先度・アフィニティ・外部 ABI・SchedContext・ページ表など：成功 */
    }
}

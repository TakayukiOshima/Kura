/*
 * kfuzz の被験物：ブロックサーバ（servers/blk）。暗号化・改ざん検知・ジャーナル・TPM のカウンタによる差戻しの検知。
 *
 * 仮想の装置：ドライバ（virtio-blk）・鍵管理サーバ（ストレージの鍵）・TPM（単調カウンタ）への Call にここで答える。
 * ディスクと TPM のカウンタは子の間で共有するメモリに置き、「電源断 → 再起動」（kf_reboot）をまたいで残す。
 * 電源断では、最後の Flush より後の書込みを入力のビットに従って失わせる（装置の書込みキャッシュ）。
 *
 * 判定（クライアントから見た約束。破れたら abort して不具合として保存する）
 *   - 読めたブロックの中身は、そのブロックに書いたどれかの版（またはまだ書いていない 0）で、壊れていない
 *   - 同じ起動の中では、最後に書いた版が読める
 *   - 再起動の後は、確定を知らされた版か、それより新しい（確定の返事の前に電源が切れた）版。知らされた版より古くはならない
 *   - トランザクション（TxBegin〜TxCommit）は、電源断の後、全部が新しいか全部が古いか（途中で確定する大きさのものは除く）
 *   - ディスクの書換え・差戻し・I/O の失敗を起こしていなければ、読み書き・確定・マウントは失敗しない。完全性の誤りも出ない
 *   - TPM があれば、ディスク全体を古い写しに戻しても、古い版は読めない（拒否されるのはよい）。空のディスクに戻しても作り直さない
 *
 * 入力の形（先頭のバイト op の下位 4 ビットが種類）
 *   0  書く：論理ブロック（2 バイト）、数 = (op >> 4) % 4 + 1
 *   1  読む：論理ブロック（2 バイト）、数 = (op >> 4) % 4 + 1
 *   2  TxBegin    3  TxCommit    4  Flush    5  Status（完全性の誤りの数を確かめる）
 *   6  電源断：何回の書込みの後か（1 バイト、0 ならすぐ）、失う書込みのビット（8 バイト）
 *   7  I/O の失敗：次の n 回（1 バイト % 16）の装置の読み書きを失敗させる
 *   8  ディスクの書換え：物理ブロック（2 バイト）、位置（2 バイト）、XOR する値（1 バイト）
 *   9  ディスクの写しを取る    10  写しに戻す（ディスク全体の差戻し）
 *   11 TPM なし（起動の前の分だけ意味がある）
 */
#define _GNU_SOURCE
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <sys/mman.h>
#include "kfuzz.h"

#define P 1024                 /* 物理ブロック数（ブロックサーバの最小） */
#define NL 1024
#define MAXV 4096              /* 版の番号の上限（これを越える版は判定の対象外） */
#define NCAND 6
#define NTX 1024

typedef struct {
    uint32_t cur;              /* この起動で最後に書いた版（cur_ok なら） */
    uint8_t cur_ok, unsure;    /* unsure：書込み・確定が失敗した（どちらでもよい） */
    uint8_t ncand, lost;       /* lost：候補を数え切れない（判定しない） */
    uint32_t durable;          /* 確定を知らされた版（0 はまだ書いていない） */
    uint32_t cand[NCAND];      /* 確定を知らされていない、より新しい版 */
} LState;

typedef struct {
    uint8_t disk[P * 4096];
    uint8_t snap[P * 4096];
    uint8_t touched[P];        /* この入力で書き換えたブロック（初めに戻すときに 0 にする） */
    int all_touched;
    int have_snap;
    uint64_t tpm, tpm_fresh;
    int no_tpm;
    int io_fail_seen, tampered, restored;
    int format_cut;            /* ディスクを作る最後（カウンタを進めた直後のヘッダの書込み）で電源が切れた：作り直せない（断るのはよい） */
    LState l[NL];
    uint32_t ver;
    uint16_t vtx[MAXV];        /* 版 → トランザクションの番号（0 は単独の書込み） */
    uint8_t txs[NTX];          /* 0 不明、1 反映された、2 反映されなかった、3 判定しない（途中で確定した・数え切れない） */
    uint16_t ntx;
    uint16_t txn;              /* 今のトランザクション（0 は外） */
    uint16_t tx_blocks;
    uint32_t tx_list[64];      /* 今のトランザクションで書いた (論理ブロック) */
    uint32_t staged[64];       /* トランザクションの外も含め、まだ確定を知らされていない論理ブロック */
    uint32_t nstaged;
} Model;
static Model *M;

/* この起動だけの状態 */
static uint32_t fail_next = 0;
static int64_t cut_after = -1;          /* あと何回の書込みで電源を切るか（-1 は切らない） */
static uint64_t cut_mask = 0;
typedef struct { uint32_t b; uint8_t before[4096]; } Unflushed;
static Unflushed unf[64];
static uint32_t n_unf = 0;
static uint64_t N_logical = 0;          /* BLK_INFO の答え */
static uint64_t pending_label = 0, pending_b = 0, pending_n = 0;
static int premount = 0;                /* マウントの前の分の入力を当てている */

static void die(const char *why, uint64_t a, uint64_t b) {
    fprintf(stderr, "kfuzz-blk: ORACLE: %s (%llu, %llu)\n", why, (unsigned long long)a, (unsigned long long)b);
    abort();
}

static int lax(void) { return M->io_fail_seen || M->tampered || M->restored || M->format_cut; }

void target_init(ServerInfo *inf) {
    M = mmap(NULL, sizeof *M, PROT_READ | PROT_WRITE, MAP_SHARED | MAP_ANONYMOUS, -1, 0);
    if (M == MAP_FAILED) { perror("mmap"); exit(2); }
    kf_map(K_SHM_VA, K_BLKDRV_DMA_PAGES * 4096);
    kf_map(K_DMA_VA, K_BLKDRV_DMA_PAGES * 4096);
    inf->policy_caps = 4;
    inf->dma_pages = K_BLKDRV_DMA_PAGES;
    inf->shm_pages = K_BLKDRV_DMA_PAGES;
}

void target_run_begin(void) {
    if (M->all_touched) memset(M->disk, 0, sizeof M->disk);
    else for (int b = 0; b < P; b++) if (M->touched[b]) memset(M->disk + (uint64_t)b * 4096, 0, 4096);
    memset(M->touched, 0, sizeof M->touched);
    M->all_touched = 0;
    M->have_snap = 0;
    M->tpm = 0; M->tpm_fresh = 1; M->no_tpm = 0;
    M->io_fail_seen = M->tampered = M->restored = M->format_cut = 0;
    memset(M->l, 0, sizeof M->l);
    M->ver = 0; M->ntx = 0; M->txn = 0; M->tx_blocks = 0; M->nstaged = 0;
    memset(M->txs, 0, sizeof M->txs);
}

int target_setup_event(int step, Event *e) { (void)step; (void)e; return 0; }

static uint32_t rd(const uint8_t **p, const uint8_t *end, int n) {
    uint32_t v = 0;
    for (int i = 0; i < n; i++) { v |= (uint32_t)(*p < end ? **p : 0) << (8 * i); if (*p < end) (*p)++; }
    return v;
}

/* ---------------- 版の中身 ---------------- */
static uint8_t fill_of(uint32_t v) { return (uint8_t)(v * 167u + 13u); }

static void make_block(uint8_t *dst, uint32_t l, uint32_t v) {
    memset(dst, fill_of(v), 4096);
    memcpy(dst, "KFZB", 4);
    memcpy(dst + 4, &l, 4);
    memcpy(dst + 8, &v, 4);
}

/* 読めた中身の版（壊れていれば die） */
static uint32_t version_of(const uint8_t *b, uint32_t l) {
    int zero = 1;
    for (int i = 0; i < 4096; i++) if (b[i]) { zero = 0; break; }
    if (zero) return 0;
    uint32_t bl, v;
    memcpy(&bl, b + 4, 4); memcpy(&v, b + 8, 4);
    if (memcmp(b, "KFZB", 4) || bl != l || v == 0 || v > M->ver) die("garbage block contents", l, v);
    for (int i = 12; i < 4096; i++) if (b[i] != fill_of(v)) die("block contents damaged", l, v);
    return v;
}

static void add_cand(LState *s, uint32_t v) {
    if (s->ncand == NCAND) { s->lost = 1; return; }
    s->cand[s->ncand++] = v;
}

static void mark_staged(uint32_t l) {
    for (uint32_t i = 0; i < M->nstaged; i++) if (M->staged[i] == l) return;
    if (M->nstaged < 64) M->staged[M->nstaged++] = l; else for (uint32_t i = 0; i < NL; i++) M->l[i].lost = 1;
}

/* 確定を知らされた：書いたブロックの最新の版が確定 */
static void acked(void) {
    for (uint32_t i = 0; i < M->nstaged; i++) {
        LState *s = &M->l[M->staged[i]];
        if (s->cur_ok && !s->unsure) { s->durable = s->cur; s->ncand = 0; s->lost = 0; }
    }
    M->nstaged = 0;
}

/* 確定が失敗した：どちらになったか分からない */
static void unsure_all(void) {
    for (uint32_t i = 0; i < M->nstaged; i++) M->l[M->staged[i]].unsure = 1;
}

static void tx_split(void) { if (M->txn && M->txn < NTX) M->txs[M->txn] = 3; }

/* 読めた版 v を判定する */
static void check_read(uint32_t l, uint32_t v) {
    LState *s = &M->l[l];
    if (s->lost || (M->restored && M->no_tpm)) { s->cur = v; s->cur_ok = 1; return; }
    if (s->cur_ok && !s->unsure) {
        if (v != s->cur) die("read returned a different version than the last one written in this boot", l, v);
        return;
    }
    /* 候補：確定済みの版、それより新しい未確定の版、（この起動で書いて失敗したなら）その版 */
    int ok = v == s->durable || (s->cur_ok && v == s->cur);
    int idx = -1;
    for (int i = 0; i < s->ncand; i++) if (s->cand[i] == v) { ok = 1; idx = i; }
    if (!ok) die(v < s->durable ? "read returned a version older than an acknowledged write" : "read returned an unexpected version", l, v);
    /* トランザクション：再起動の後に初めて読めた版について、候補のうち読めた版より新しいものは反映されなかった、読めた版は
       反映された（同じ起動の中で読めた版は、確定の失敗の後に作業領域から読めたものかもしれず、ディスクのことは分からない） */
    for (int i = 0; i < s->ncand && !s->cur_ok; i++) {
        uint32_t c = s->cand[i];
        if (c >= MAXV) continue;
        uint16_t t = M->vtx[c];
        if (!t || t >= NTX || M->txs[t] == 3) continue;
        int applied = i == idx ? 1 : (idx < 0 || i > idx) ? 2 : 0;
        if (!applied) continue;
        if (M->txs[t] && M->txs[t] != applied) die("a transaction was applied only in part after a power cut", l, t);
        M->txs[t] = (uint8_t)applied;
    }
    /* 再起動の後に初めて読めた版はディスクにある：確定済みとみなす（同じ起動の中で書いた版は、まだ確定していないかもしれない） */
    if (!s->cur_ok) { s->durable = v; s->ncand = 0; }
    s->cur = v; s->cur_ok = 1;
}

/* ---------------- 電源断と再起動 ---------------- */
static void power_cut(void) {
    /* 最後の Flush より後の書込みを、新しいものから、ビットが立っていれば失わせる。同じブロックのより新しい書込みを
       残したなら、古いものは失わせない（ブロックの中身は書いたどれかの版になる） */
    static uint32_t kept[64]; uint32_t nk = 0;
    for (int i = (int)n_unf - 1; i >= 0; i--) {
        int newer_kept = 0;
        for (uint32_t j = 0; j < nk; j++) if (kept[j] == unf[i].b) newer_kept = 1;
        if (((cut_mask >> i) & 1) && !newer_kept) memcpy(M->disk + (uint64_t)unf[i].b * 4096, unf[i].before, 4096);
        else if (nk < 64) kept[nk++] = unf[i].b;
    }
    /* ヘッダ（物理ブロック 0）が空のままカウンタだけ進んだ：ブロックサーバは消されたディスクと区別できず、作り直さない */
    if (!M->tpm_fresh && !M->no_tpm) {
        int blank = 1;
        for (int i = 0; i < 4096; i++) if (M->disk[i]) { blank = 0; break; }
        if (blank) M->format_cut = 1;
    }
    /* モデル：この起動の状態を捨てる。確定を知らされていない書込みは候補として残る */
    for (uint32_t l = 0; l < NL; l++) {
        LState *s = &M->l[l];
        s->cur_ok = 0; s->unsure = 0;   /* 確定を知らされていない書込み（失敗したものも）は候補に残っている */
    }
    /* 開いていたトランザクションは確定していない：全部古いはず（途中で確定する大きさなら判定しない） */
    if (M->txn && M->txn < NTX && M->txs[M->txn] != 3) M->txs[M->txn] = M->tx_blocks > 40 ? 3 : 0;
    M->txn = 0; M->nstaged = 0;
    kf_reboot();
}

/* ---------------- 起動の前の分（写しを取った直後と再起動の直後） ---------------- */
static int apply_config_op(const uint8_t **p, const uint8_t *end);

/* ---------------- クライアントの要求 ---------------- */
int target_next_event(const uint8_t **p, const uint8_t *end, Event *e) {
    while (*p < end && apply_config_op(p, end)) {}
    if (*p >= end) return 0;
    uint8_t op = *(*p)++;
    e->badge = K_BLK_BADGE_IO;
    e->len = 2;
    uint32_t kind = op & 15, n = (op >> 4) % 4 + 1;
    uint8_t *buf = (uint8_t *)(K_DMA_VA + K_BLKDRV_DATA_OFF);
    switch (kind) {
    case 0: case 1: {
        uint32_t l = rd(p, end, 2) % 1100;   /* 範囲の外も少し */
        e->label = kind == 0 ? K_BLK_WRITE : K_BLK_READ;
        e->mr[0] = l; e->mr[1] = n;
        if (kind == 0) {
            for (uint32_t k = 0; k < n; k++) {
                uint32_t v = ++M->ver;
                make_block(buf + k * 4096, l + k, v);
                if (l + k < NL && v < MAXV) {
                    LState *s = &M->l[l + k];
                    /* 前に書いた未確定の版は候補に残る */
                    if (s->cur_ok && s->cur != s->durable) {
                        int have = 0;
                        for (int i = 0; i < s->ncand; i++) if (s->cand[i] == s->cur) have = 1;
                        if (!have) add_cand(s, s->cur);
                    }
                    add_cand(s, v);
                    s->cur = v; s->cur_ok = 1; s->unsure = 0;
                    M->vtx[v] = M->txn;
                    mark_staged(l + k);
                    if (M->txn) {
                        int have = 0;
                        for (uint32_t i = 0; i < M->tx_blocks && i < 64; i++) if (M->tx_list[i] == l + k) have = 1;
                        if (!have) { if (M->tx_blocks < 64) M->tx_list[M->tx_blocks] = l + k; M->tx_blocks++; }
                        if (M->tx_blocks > 40) tx_split();
                    }
                }
            }
        }
        break;
    }
    case 2:
        e->label = K_BLK_TX_BEGIN; e->len = 0;
        if (!M->txn && M->ntx + 1 < NTX) { M->txn = ++M->ntx; M->tx_blocks = 0; }
        break;
    case 3: e->label = K_BLK_TX_COMMIT; e->len = 0; break;
    case 4: e->label = K_BLK_FLUSH; e->len = 0; tx_split(); break;
    default: e->label = K_BLK_STATUS; e->len = 0; break;
    }
    pending_label = e->label; pending_b = e->mr[0]; pending_n = e->mr[1];
    return 1;
}

/* ブロックサーバの返事を判定する */
void target_reply(Regs *r) {
    uint64_t label = pending_label;
    pending_label = 0;
    if (!label) return;
    uint64_t st = r->rdx;
    int in_range = pending_b < N_logical && pending_n <= N_logical - pending_b;
    if (label == K_BLK_STATUS) {
        if (st == K_OK && r->r8 != 0 && !lax()) die("integrity errors without tampering or I/O errors", r->r8, 0);
        return;
    }
    if (label == K_BLK_READ) {
        if (st != K_OK) {
            if (in_range && N_logical && !lax()) die("read failed without tampering or I/O errors", pending_b, st);
            return;
        }
        if (!in_range) die("read outside the disk succeeded", pending_b, pending_n);
        const uint8_t *buf = (const uint8_t *)(K_DMA_VA + K_BLKDRV_DATA_OFF);
        for (uint64_t k = 0; k < pending_n; k++) {
            uint64_t l = pending_b + k;
            if (l >= NL) continue;
            check_read((uint32_t)l, version_of(buf + k * 4096, (uint32_t)l));
        }
        return;
    }
    if (label == K_BLK_WRITE) {
        if (st != K_OK) {
            if (in_range && N_logical && !lax()) die("write failed without tampering or I/O errors", pending_b, st);
            /* 範囲の外は書く前に断る。範囲の中なら、ブロックサーバはこの書込みと前の分を確定したかもしれない */
            if (in_range) unsure_all();
            return;
        }
        if (!M->txn) acked();
        return;
    }
    if (label == K_BLK_TX_COMMIT || label == K_BLK_FLUSH) {
        if (st != K_OK) {
            if (N_logical && !lax()) die("commit or flush failed without tampering or I/O errors", label, st);
            unsure_all();
        } else {
            acked();
            if (label == K_BLK_FLUSH) n_unf = 0;
        }
        if (label == K_BLK_TX_COMMIT) M->txn = 0;
        return;
    }
}

static int apply_config_op(const uint8_t **p, const uint8_t *end) {
    uint8_t op = **p;
    switch (op & 15) {
    case 6: {
        (*p)++;
        uint32_t k = rd(p, end, 1);
        uint64_t mask = rd(p, end, 4) | (uint64_t)rd(p, end, 4) << 32;
        cut_mask = mask;
        if (k == 0) power_cut();
        cut_after = k;
        return 1;
    }
    case 7: (*p)++; fail_next = rd(p, end, 1) % 16; if (fail_next) M->io_fail_seen = 1; return 1;
    case 8: {
        (*p)++;
        uint32_t b = rd(p, end, 2) % P, off = rd(p, end, 2) % 4096, x = rd(p, end, 1);
        if (x) { M->disk[(uint64_t)b * 4096 + off] ^= (uint8_t)x; M->touched[b] = 1; M->tampered = 1; }
        return 1;
    }
    case 9: (*p)++; memcpy(M->snap, M->disk, sizeof M->disk); M->have_snap = 1; return 1;
    case 10:
        (*p)++;
        if (M->have_snap && memcmp(M->snap, M->disk, sizeof M->disk)) { memcpy(M->disk, M->snap, sizeof M->disk); M->all_touched = 1; M->restored = 1; }
        return 1;
    case 11: (*p)++; if (premount) M->no_tpm = 1; return 1;
    case 12: case 13: case 14: case 15: (*p)++; return 1;   /* 予備 */
    default: return 0;
    }
}

/* ---------------- 装置 ---------------- */
int target_syscall(Regs *r) {
    /* 結合テストの合図（Notification）を見る NBRecv には、何も来ていないと答える（入力を消費しない） */
    if ((r->rax == K_SYS_NBRECV || r->rax == K_SYS_RECV) && r->rdi == K_S_NTFN) { r->rax = K_E_TIMEOUT; r->rdi = 0; return 1; }
    return 0;
}

static int forked_once = 0;

void target_call(Regs *r) {
    uint64_t cap = r->rdi, label = (r->rsi >> 12) & 0xfffff, b = r->rdx, n = r->r8;
    uint64_t st = K_OK, m1 = 0, m2 = 0, m3 = 0;
    if (!forked_once) {
        /* 最初の Call（鍵の要求、マウントの初め）で写しを取る。再起動はここから始まる */
        forked_once = 1;
        kf_fork_here();
    }
    if (cap == K_S_POLICY_CAPS + 2 && label == K_KEYS_STORAGE_KEY) {
        /* 起動の前の分の入力（TPM なし・ディスクの書換えなど）を当てる */
        premount = 1;
        while (kf_in_p < kf_in_end && apply_config_op(&kf_in_p, kf_in_end)) {}
        premount = 0;
        for (int i = 0; i < 32; i++) ((uint8_t *)(K_IPC_BUFFER_VA + 32))[i] = (uint8_t)(0xA5 ^ i * 7);
    } else if (cap == K_S_POLICY_CAPS + 3) {
        if (M->no_tpm) st = K_E_FAILED_LOOKUP;
        else if (label == K_TPM_COUNTER) { m1 = M->tpm; m2 = M->tpm_fresh; }
        else if (label == K_TPM_ADVANCE) { M->tpm++; M->tpm_fresh = 0; m1 = M->tpm; }
        else st = K_E_ILLEGAL_OPERATION;
    } else if (cap == K_S_POLICY_CAPS) {
        uint8_t *data = (uint8_t *)(K_SHM_VA + K_BLKDRV_DATA_OFF);
        switch (label) {
        case K_BLK_INFO: m1 = P; m2 = K_BLKDRV_MAX_BLOCKS; m3 = 1; break;
        case K_BLK_READ: case K_BLK_WRITE:
            if (fail_next) { fail_next--; st = 5; break; }
            if (n == 0 || n > K_BLKDRV_MAX_BLOCKS || b >= P || n > P - b) { st = K_E_RANGE; break; }
            if (label == K_BLK_READ) { memcpy(data, M->disk + b * 4096, n * 4096); break; }
            for (uint64_t k = 0; k < n; k++) {
                if (n_unf == 64) n_unf = 0;   /* 覚えきれない：それより前は書けたものとする */
                if (n_unf < 64) { unf[n_unf].b = (uint32_t)(b + k); memcpy(unf[n_unf].before, M->disk + (b + k) * 4096, 4096); n_unf++; }
                memcpy(M->disk + (b + k) * 4096, data + k * 4096, 4096);
                M->touched[b + k] = 1;
                if (cut_after > 0 && --cut_after == 0) power_cut();
            }
            break;
        case K_BLK_FLUSH:
            if (fail_next) { fail_next--; st = 5; break; }
            n_unf = 0;
            break;
        default: st = K_E_ILLEGAL_OPERATION;
        }
    } else {
        r->rax = K_E_INVALID_CAPABILITY;
        return;
    }
    r->rax = K_OK; r->rdx = st; r->r8 = m1; r->r9 = m2; r->r10 = m3;
}

/* BLK_INFO の答え（論理ブロック数）は、ブロックサーバの起動の出力から分かる前でも、配置の計算で同じ値になる */
__attribute__((constructor)) static void logical_size(void) {
    uint64_t n = P - 1 - 129;
    for (;;) {
        uint64_t nm = (n + 63) / 64, nh = (nm + 127) / 128;
        if (n + nm + nh + 1 + 129 <= P) break;
        n--;
    }
    N_logical = n;
}

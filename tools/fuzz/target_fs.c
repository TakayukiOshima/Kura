/*
 * kfuzz の被験物：ファイルサーバ（servers/fs）の KuraFS（ディスクの形式）。
 *
 * ブロックドライバ（ブロックサーバ）への Call はここで答え、ディスクは手元の配列（KF_DISK：tools/covfuzz.py が作る
 * 正しい KuraFS の像。ファイル・ディレクトリ・間接ブロックを使うファイルがある）。サーバは起動の中でマウントするので、
 * 最初のブロック I/O（BLK_INFO）のところで写しを取り、入力の先頭のディスクの書換えを当ててからマウントさせる。
 *
 * 入力の形（先頭のバイト op の下位 3 ビットが種類）
 *   0, 1  ディスクの書換え：ブロック（1 バイト）、位置（2 バイト）、長さ（1 バイト）、内容。マウントの前の分は先にまとめて当てる
 *   2     ブロック I/O の失敗：次の n 回（1 バイト）の読み書きを失敗させる
 *   3     ディスクのブロック数を変える（マウントの前だけ意味がある。1 バイト × 8）
 *   4〜7  クライアントの要求：badge の番号、label（FS_* の何番目か）、MR0〜3（各 2 バイト）、IPC バッファのバイト数、バイト列
 *         （パスは「/data/」の後ろに続ける形で、op の 0x40 が立っていればそのまま）
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include "kfuzz.h"

#define NB_MAX 256
static uint8_t disk[NB_MAX * 4096];
static uint64_t nb = 0;          /* 像のブロック数 */
static uint64_t nb_report = 0;   /* BLK_INFO で答えるブロック数 */
static uint32_t fail_next = 0;

static const uint64_t BADGES[] = {
    K_FS_BADGE_READ | K_FS_BADGE_WRITE | K_FS_DIR_DATA | K_FS_DIR_TMP,
    K_FS_BADGE_READ | K_FS_DIR_DATA,
    K_FS_BADGE_READ | K_FS_BADGE_WRITE | K_FS_DIR_DATA | K_FS_DIR_WWW | K_FS_DIR_ETC | 0x100000,
    K_FS_BADGE_READ | K_FS_DIR_WWW,
};
#define NBADGES (sizeof BADGES / sizeof BADGES[0])

void target_init(ServerInfo *inf) {
    FILE *f = fopen(KF_DISK, "rb");
    if (!f) { fprintf(stderr, "kfuzz: cannot open the disk image %s\n", KF_DISK); exit(2); }
    size_t n = fread(disk, 1, sizeof disk, f);
    fclose(f);
    nb = nb_report = n / 4096;
    kf_map(K_SHM_VA, K_BLKDRV_DMA_PAGES * 4096);
    kf_map(K_INITRD_VA, 4096);
    inf->policy_caps = 1;
    inf->shm_pages = K_BLKDRV_DMA_PAGES;
}

int target_setup_event(int step, Event *e) { (void)step; (void)e; return 0; }

static uint32_t rd(const uint8_t **p, const uint8_t *end, int n) {
    uint32_t v = 0;
    for (int i = 0; i < n; i++) { v |= (uint32_t)(*p < end ? **p : 0) << (8 * i); if (*p < end) (*p)++; }
    return v;
}

/* ディスクの書換えなど、要求ではない項目を当てる。要求なら 0 を返す（p は動かさない） */
static int apply_disk_op(const uint8_t **p, const uint8_t *end) {
    uint8_t op = **p;
    switch (op & 7) {
    case 0: case 1: {
        (*p)++;
        uint32_t b = rd(p, end, 1) % nb, off = rd(p, end, 2) % 4096, n = rd(p, end, 1);
        if (n > (uint32_t)(end - *p)) n = (uint32_t)(end - *p);
        if (off + n > 4096) n = 4096 - off;
        memcpy(disk + b * 4096 + off, *p, n);
        *p += n;
        return 1;
    }
    case 2: (*p)++; fail_next = rd(p, end, 1) % 16; return 1;
    case 3: (*p)++; nb_report = rd(p, end, 1) * 8; return 1;
    default: return 0;
    }
}

int target_next_event(const uint8_t **p, const uint8_t *end, Event *e) {
    while (*p < end && apply_disk_op(p, end)) {}
    if (*p >= end) return 0;
    uint8_t op = *(*p)++;
    e->badge = BADGES[rd(p, end, 1) % NBADGES];
    e->label = K_FS_OPEN + rd(p, end, 1) % (K_FS_FCHOWN - K_FS_OPEN + 1);
    e->len = 4;
    for (int i = 0; i < 4; i++) e->mr[i] = rd(p, end, 2);
    uint32_t nb_ = rd(p, end, 1);
    if (nb_ > (uint32_t)(end - *p)) nb_ = (uint32_t)(end - *p);
    uint32_t k = 0;
    /* パスの要求（Open・Opendir・Unlink・Mkdir・Rename・Symlink・Readlink・Chmod・Chown）は「/data/」から始める（op の 0x10 なら「/tmp/」）。
     * MR0 はパスの長さ。Symlink は Rename と同じく「|」で 2 つに分ける（行き先も「/data/」から） */
    int path = e->label == K_FS_OPEN || e->label == K_FS_OPENDIR || e->label == K_FS_UNLINK || e->label == K_FS_MKDIR || e->label == K_FS_RENAME ||
               e->label == K_FS_SYMLINK || e->label == K_FS_READLINK || e->label == K_FS_CHMOD || e->label == K_FS_CHOWN;
    const char *root = (op & 0x10) ? "/tmp/" : "/data/";
    size_t rl = (op & 0x10) ? 5 : 6;
    if (op & 0x20) e->mr[1] <<= 16;   /* 大きな位置・大きさ（Read・Write・Truncate） */
    if (nb_ > 900) nb_ = 900;
    if (path && !(op & 0x40)) { memcpy(e->bytes, root, rl); k = rl; }
    const uint8_t *bar = (e->label == K_FS_RENAME || e->label == K_FS_SYMLINK) ? memchr(*p, '|', nb_) : 0;
    if (bar && !(op & 0x40)) {
        /* Rename・Symlink：「|」で 2 つのパスに分ける。MR0・MR1 がそれぞれの長さ */
        uint32_t a = (uint32_t)(bar - *p);
        memcpy(e->bytes + k, *p, a);
        memcpy(e->bytes + k + a, root, rl);
        memcpy(e->bytes + k + a + rl, bar + 1, nb_ - a - 1);
        e->nbytes = k + a + rl + nb_ - a - 1;
        if (!(op & 0x80)) { e->mr[0] = k + a; e->mr[1] = rl + nb_ - a - 1; }
    } else {
        memcpy(e->bytes + k, *p, nb_);
        e->nbytes = k + nb_;
        if (path && !(op & 0x80)) e->mr[0] = e->nbytes;
    }
    *p += nb_;
    return 1;
}

/* ブロックドライバ（ブロックサーバ）への Call */
void target_call(Regs *r) {
    uint64_t label = (r->rsi >> 12) & 0xfffff, b = r->rdx, n = r->r8;
    uint64_t st = K_OK, m1 = 0, m2 = 0, m3 = 0;
    uint8_t *data = (uint8_t *)(K_SHM_VA + K_BLKDRV_DATA_OFF);
    if (r->rdi != K_S_POLICY_CAPS) { r->rax = K_E_INVALID_CAPABILITY; return; }
    switch (label) {
    case K_BLK_INFO:
        /* 最初のブロック I/O：ここで写しを取り、入力の先頭のディスクの書換えを当ててからマウントさせる */
        kf_fork_here();
        while (kf_in_p < kf_in_end && apply_disk_op(&kf_in_p, kf_in_end)) {}
        m1 = nb_report; m2 = K_BLKDRV_MAX_BLOCKS; m3 = 1;
        break;
    case K_BLK_READ: case K_BLK_WRITE:
        if (fail_next) { fail_next--; st = 5; break; }
        if (n == 0 || n > K_BLKDRV_MAX_BLOCKS || b >= nb_report || b >= nb || n > nb - b || n > nb_report - b) { st = K_E_RANGE; break; }
        if (label == K_BLK_READ) memcpy(data, disk + b * 4096, n * 4096); else memcpy(disk + b * 4096, data, n * 4096);
        break;
    case K_BLK_FLUSH: case K_BLK_TX_BEGIN: case K_BLK_TX_COMMIT: break;
    default: st = K_E_ILLEGAL_OPERATION;
    }
    r->rax = K_OK; r->rdx = st; r->r8 = m1; r->r9 = m2; r->r10 = m3;
}

/*
 * kfuzz の被験物：ネットワークサーバ（servers/net）。入力はパケット（Ethernet のフレーム）とアプリのソケット操作と
 * 時間の経過を並べたもの。
 *
 * 入力の形（先頭のバイト op の下位 3 ビットが種類）
 *   0〜3  フレーム：長さ（2 バイト、little endian）、フレーム。IPv4 のヘッダと TCP・UDP・ICMP、IPv6 の TCP・UDP・ICMPv6 の
 *         チェックサムは書き直す（op の最上位ビットが立っていればそのまま）。ドライバの受信（NETDRV_RX）として渡す。
 *         op の 0x40 が立った TCP のセグメントは、ACK の番号を、サーバが最後に送った同じ接続のセグメントの次の番号にする
 *         （サーバの初期シーケンス番号を知らなくても、3 ウェイハンドシェイクの先に進めるように）
 *   4     アプリの要求：badge の番号、label（NET_* の何番目か）、MR0〜3（各 4 バイト）、IPC バッファのバイト数（÷4）、バイト列
 *   5     時間の経過（1 バイト × 1 ms）
 *   6     ドライバの送信の取り出し（NETDRV_TX_PULL）。op の最上位ビットが立っていれば、共有リングに書く（位置 2 バイト・長さ 1 バイト・内容）
 *   7     時間の経過（1 バイト × 100 ms）
 */
#include <string.h>
#include "kfuzz.h"

#define MAC 0x563412005452ull          /* 52:54:00:12:34:56（先頭のバイトが下位） */
#define RINGS 2

static const uint64_t BADGES[] = { 443, 80, K_NET_BADGE_UDP | 8080, K_NET_BADGE_CONNECT | K_NET_BADGE_TEST, K_NET_BADGE_UDP | K_NET_BADGE_CONNECT, 0 };
#define NBADGES (sizeof BADGES / sizeof BADGES[0])
static uint32_t rx_slot = 0;
#define NPULL 64
static uint32_t pulled[NPULL], n_pulled = 0;   /* 取り出させた送信バッファの番号（新しいものが後ろ） */

void target_init(ServerInfo *inf) {
    kf_map(K_SHM_VA, K_NETDRV_DMA_PAGES * 4096);
    kf_map(K_RING_VA, RINGS * K_RING_BYTES);
    inf->shm_pages = K_NETDRV_DMA_PAGES;
    inf->ring_groups = 1;
    inf->ring_badge[0] = 443;
    inf->ring_va[0] = K_RING_VA;
    inf->ring_count[0] = RINGS;
    inf->ring_first[0] = 0;
}

static void app(Event *e, uint64_t badge, uint64_t label, uint64_t m0, uint64_t m1) {
    e->badge = badge; e->label = label; e->len = 4; e->mr[0] = m0; e->mr[1] = m1;
}

static void fix_checksums(uint8_t *f, uint32_t n);

/* 受信バッファに置いてドライバの受信として渡す */
static void rx_frame(Event *e, const uint8_t *f, uint32_t n) {
    uint32_t slot = rx_slot++ % K_NETDRV_NBUF;
    uint8_t *d = (uint8_t *)(K_SHM_VA + K_NETDRV_RX_BUF_OFF + slot * K_NETDRV_BUF_SIZE + K_NETDRV_HDR);
    memcpy(d, f, n);
    fix_checksums(d, n);
    e->badge = K_NETDRV_BADGE; e->label = K_NETDRV_RX; e->len = 2; e->mr[0] = slot; e->mr[1] = n;
}

/* 相手（10.0.2.2・fe80::2、52:54:00:ab:cd:ef）の ARP の応答と近隣広告：アドレスの解決を待たずに送れるように */
static const uint8_t ARP_REPLY[42] = { 0x52, 0x54, 0, 0x12, 0x34, 0x56, 0x52, 0x54, 0, 0xab, 0xcd, 0xef, 8, 6,
    0, 1, 8, 0, 6, 4, 0, 2, 0x52, 0x54, 0, 0xab, 0xcd, 0xef, 10, 0, 2, 2, 0x52, 0x54, 0, 0x12, 0x34, 0x56, 10, 0, 2, 15 };
static const uint8_t NA[86] = { 0x52, 0x54, 0, 0x12, 0x34, 0x56, 0x52, 0x54, 0, 0xab, 0xcd, 0xef, 0x86, 0xdd,
    0x60, 0, 0, 0, 0, 32, 58, 255,
    0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
    0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0x50, 0x54, 0, 0xff, 0xfe, 0x12, 0x34, 0x56,
    136, 0, 0, 0, 0x60, 0, 0, 0,
    0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
    2, 1, 0x52, 0x54, 0, 0xab, 0xcd, 0xef };

int target_setup_event(int step, Event *e) {
    switch (step) {
    case 0: e->badge = K_NETDRV_BADGE; e->label = K_NETDRV_HELLO; e->len = 1; e->mr[0] = MAC; return 1;
    /* DHCP の応答はないので、5 回（1 秒おき）で固定のアドレス 10.0.2.15 に切り替わるまで待つ */
    case 1: case 2: case 3: case 4: case 5: case 6: case 7: e->timeout = 1100000000ull; return 1;
    case 8: app(e, 443, K_NET_LISTEN, 443, 0); return 1;
    case 9: app(e, 80, K_NET_LISTEN, 80, 0); return 1;
    case 10: app(e, K_NET_BADGE_UDP | 8080, K_NET_UDP_BIND, 8080, 0); return 1;
    case 11: app(e, K_NET_BADGE_UDP | 8080, K_NET_LISTEN, 8080, 0); return 1;
    case 12: rx_frame(e, ARP_REPLY, sizeof ARP_REPLY); return 1;
    case 13: rx_frame(e, NA, sizeof NA); return 1;
    }
    step -= 2;
    /* 起動中に溜まった送信（DHCP・ARP・近隣探索）を取り出しておく */
    if (step < 12 + 24) {
        e->badge = K_NETDRV_BADGE; e->label = K_NETDRV_TX_PULL; e->len = 1; e->mr[0] = (uint64_t)(step - 12) % K_NETDRV_NBUF;
        return 1;
    }
    return 0;
}

/* ---- チェックサム ---- */
static uint32_t sum16(const uint8_t *p, uint32_t n, uint32_t s) {
    for (uint32_t i = 0; i + 1 < n; i += 2) s += (uint32_t)(p[i] << 8 | p[i + 1]);
    if (n & 1) s += (uint32_t)p[n - 1] << 8;
    return s;
}
static uint16_t fold(uint32_t s) { while (s >> 16) s = (s & 0xffff) + (s >> 16); return (uint16_t)~s; }
static void put16(uint8_t *p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }

static void fix_l4(uint8_t proto, uint8_t *l4, uint32_t n, uint32_t pseudo) {
    uint32_t off;
    if (proto == 6) off = 16; else if (proto == 17) off = 6; else if (proto == 1 || proto == 58) off = 2; else return;
    if (n < off + 2) return;
    put16(l4 + off, 0);
    uint32_t s = sum16(l4, n, proto == 1 ? 0 : pseudo);
    uint16_t c = fold(s);
    if (proto == 17 && c == 0) c = 0xffff;
    put16(l4 + off, c);
}

static void fix_checksums(uint8_t *f, uint32_t n) {
    if (n < 14) return;
    uint16_t type = (uint16_t)(f[12] << 8 | f[13]);
    uint8_t *ip = f + 14; uint32_t rest = n - 14;
    if (type == 0x0800 && rest >= 20) {
        uint32_t ihl = (ip[0] & 15) * 4u;
        if (ihl < 20 || ihl > rest) return;
        put16(ip + 10, 0);
        put16(ip + 10, fold(sum16(ip, ihl, 0)));
        uint32_t tot = (uint32_t)(ip[2] << 8 | ip[3]);
        if (tot > rest || tot < ihl) tot = rest;
        uint16_t frag = (uint16_t)(ip[6] << 8 | ip[7]);
        if (frag & 0x3fff) return;   /* 断片は、つなげた後のチェックサムなので触らない */
        uint32_t l4n = tot - ihl;
        uint32_t ps = sum16(ip + 12, 8, 0) + ip[9] + l4n;
        fix_l4(ip[9], ip + ihl, l4n, ps);
    } else if (type == 0x86DD && rest >= 40) {
        uint32_t pl = (uint32_t)(ip[4] << 8 | ip[5]);
        if (pl > rest - 40) pl = rest - 40;
        uint32_t ps = sum16(ip + 8, 32, 0) + pl + ip[6];
        fix_l4(ip[6], ip + 40, pl, ps);
    }
}

/* TCP のセグメント f（Ethernet から）の L4 の位置・長さ。TCP でなければ 0 */
static uint8_t *tcp_of(uint8_t *f, uint32_t n, uint32_t *l4n, int *v6) {
    if (n < 14) return 0;
    uint16_t type = (uint16_t)(f[12] << 8 | f[13]);
    uint8_t *ip = f + 14; uint32_t rest = n - 14;
    if (type == 0x0800 && rest >= 20 && ip[9] == 6) {
        uint32_t ihl = (ip[0] & 15) * 4u, tot = (uint32_t)(ip[2] << 8 | ip[3]);
        if (ihl < 20 || tot > rest || tot < ihl + 20) return 0;
        *l4n = tot - ihl; *v6 = 0; return ip + ihl;
    }
    if (type == 0x86DD && rest >= 60 && ip[6] == 6) {
        uint32_t pl = (uint32_t)(ip[4] << 8 | ip[5]);
        if (pl > rest - 40 || pl < 20) return 0;
        *l4n = pl; *v6 = 1; return ip + 40;
    }
    return 0;
}
static uint32_t get32(const uint8_t *p) { return (uint32_t)p[0] << 24 | p[1] << 16 | p[2] << 8 | p[3]; }

static void auto_ack(uint8_t *f, uint32_t n) {
    uint32_t l4n; int v6;
    uint8_t *t = tcp_of(f, n, &l4n, &v6);
    if (!t) return;
    for (int i = (int)n_pulled - 1; i >= 0 && i >= (int)n_pulled - NPULL; i--) {
        uint8_t *g = (uint8_t *)(K_SHM_VA + K_NETDRV_TX_BUF_OFF + pulled[i % NPULL] * K_NETDRV_BUF_SIZE + K_NETDRV_HDR);
        uint32_t gn, gl4; int gv6;
        uint8_t *u = tcp_of(g, 1514, &gl4, &gv6);
        if (!u || gv6 != v6 || memcmp(u, t + 2, 2) || memcmp(u + 2, t, 2)) continue;
        uint32_t hl = (u[12] >> 4) * 4u;
        gn = gl4 > hl ? gl4 - hl : 0;
        uint32_t ack = get32(u + 4) + gn + ((u[13] & 2) ? 1 : 0) + ((u[13] & 1) ? 1 : 0);
        t[8] = (uint8_t)(ack >> 24); t[9] = (uint8_t)(ack >> 16); t[10] = (uint8_t)(ack >> 8); t[11] = (uint8_t)ack;
        t[13] |= 0x10;
        return;
    }
}

static uint32_t rd(const uint8_t **p, const uint8_t *end, int n) {
    uint32_t v = 0;
    for (int i = 0; i < n; i++) { v |= (uint32_t)(*p < end ? **p : 0) << (8 * i); if (*p < end) (*p)++; }
    return v;
}

int target_next_event(const uint8_t **p, const uint8_t *end, Event *e) {
    if (*p >= end) return 0;
    uint8_t op = *(*p)++;
    switch (op & 7) {
    case 0: case 1: case 2: case 3: {
        uint32_t n = rd(p, end, 2) & 0x7ff;
        if (n > (uint32_t)(end - *p)) n = (uint32_t)(end - *p);
        if (n > 1514) n = 1514;
        uint32_t slot = rx_slot++ % K_NETDRV_NBUF;
        uint8_t *f = (uint8_t *)(K_SHM_VA + K_NETDRV_RX_BUF_OFF + slot * K_NETDRV_BUF_SIZE + K_NETDRV_HDR);
        memcpy(f, *p, n);
        *p += n;
        if (op & 0x40) auto_ack(f, n);
        if (!(op & 0x80)) fix_checksums(f, n);
        e->badge = K_NETDRV_BADGE; e->label = K_NETDRV_RX; e->len = 2; e->mr[0] = slot; e->mr[1] = n;
        return 1;
    }
    case 4: {
        e->badge = BADGES[rd(p, end, 1) % NBADGES];
        e->label = K_NET_LISTEN + rd(p, end, 1) % (K_NET_RING_KICK - K_NET_LISTEN + 1);
        e->len = 4;
        for (int i = 0; i < 4; i++) e->mr[i] = rd(p, end, 4);
        /* MR の上位 32 ビットの旗（NET_SEND_MORE・NET_RECV_PARTIAL）も届くように */
        if (op & 0x80) e->mr[1] |= 1ull << 32;
        uint32_t nb = rd(p, end, 1) * 4;
        if (nb > (uint32_t)(end - *p)) nb = (uint32_t)(end - *p);
        if (nb > sizeof e->bytes) nb = sizeof e->bytes;
        memcpy(e->bytes, *p, nb); e->nbytes = nb; *p += nb;
        return 1;
    }
    case 5: e->timeout = (rd(p, end, 1) + 1) * 1000000ull; return 1;
    case 6:
        if (op & 0x80) {
            uint32_t off = rd(p, end, 2) * 8 % (RINGS * K_RING_BYTES);
            uint32_t n = rd(p, end, 1);
            if (n > (uint32_t)(end - *p)) n = (uint32_t)(end - *p);
            if (off + n > RINGS * K_RING_BYTES) n = RINGS * K_RING_BYTES - off;
            memcpy((void *)(K_RING_VA + off), *p, n); *p += n;
            e->timeout = 1000;   /* 書くだけ（時間はほとんど進めない） */
            return 1;
        }
        e->badge = K_NETDRV_BADGE; e->label = K_NETDRV_TX_PULL; e->len = 1; e->mr[0] = rd(p, end, 1) % 40;
        if (e->mr[0] < K_NETDRV_NBUF) pulled[n_pulled++ % NPULL] = (uint32_t)e->mr[0];
        return 1;
    default: e->timeout = (rd(p, end, 1) + 1) * 100000000ull; return 1;
    }
}

void target_call(Regs *r) { r->rax = K_OK; r->rdx = 0; }

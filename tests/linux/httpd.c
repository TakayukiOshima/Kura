/* Kura の TCP/IP スタックの試験用 HTTP サーバ（FR-23、T-12）。libc を使わない静的な x86-64 Linux 実行ファイル。
 * 80 番で待ち受け（Kura ではポリシーで許可）、/srv/www のファイルを HTTP/1.0 で返す。epoll で受け付け、
 * write と sendfile で送る（送信バッファが一杯なら EPOLLOUT を待つ）。"GET /quit" を受けたら終了する。
 * ホスト側（tools/kura.py）が QEMU のポート転送を通して要求を送り、内容を確かめる。
 */
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;
typedef int i32;
typedef unsigned short u16;
typedef unsigned char u8;

static i64 sc6(i64 n, i64 a, i64 b, i64 c, i64 d, i64 e, i64 f) {
    register i64 r10 __asm__("r10") = d;
    register i64 r8 __asm__("r8") = e;
    register i64 r9 __asm__("r9") = f;
    i64 ret;
    __asm__ volatile("syscall" : "=a"(ret) : "a"(n), "D"(a), "S"(b), "d"(c), "r"(r10), "r"(r8), "r"(r9) : "rcx", "r11", "memory");
    return ret;
}
#define SC(n, ...) sc6_(n, __VA_ARGS__, 0, 0, 0, 0, 0, 0)
#define sc6_(n, a, b, c, d, e, f, ...) sc6((n), (i64)(a), (i64)(b), (i64)(c), (i64)(d), (i64)(e), (i64)(f))

enum {
    SYS_read = 0, SYS_write = 1, SYS_close = 3, SYS_fstat = 5, SYS_lseek = 8, SYS_mmap = 9, SYS_mprotect = 10, SYS_munmap = 11,
    SYS_brk = 12, SYS_pread64 = 17, SYS_writev = 20, SYS_sched_yield = 24, SYS_nanosleep = 35, SYS_getpid = 39, SYS_sendfile = 40,
    SYS_socket = 41, SYS_connect = 42, SYS_sendto = 44, SYS_recvfrom = 45, SYS_shutdown = 48, SYS_bind = 49, SYS_listen = 50,
    SYS_setsockopt = 54, SYS_clone = 56, SYS_fork = 57, SYS_exit = 60, SYS_uname = 63, SYS_fcntl = 72, SYS_getdents64 = 217,
    SYS_set_tid_address = 218, SYS_clock_gettime = 228, SYS_exit_group = 231, SYS_epoll_wait = 232, SYS_epoll_ctl = 233,
    SYS_openat = 257, SYS_accept4 = 288, SYS_epoll_create1 = 291, SYS_getrandom = 318, SYS_futex = 202, SYS_arch_prctl = 158,
    SYS_io_uring_setup = 425, SYS_io_uring_enter = 426, SYS_gettid = 186,
};
#define AT_FDCWD (-100)
#define EAGAIN 11
#define EACCES 13
#define EPERM 1
#define EINPROGRESS 115
#define ENOSYS 38

static void out(const char *s) { u64 n = 0; while (s[n]) n++; SC(SYS_write, 1, s, n); }
static void outn(i64 v) {
    char b[24]; int i = 23; int neg = v < 0; u64 x = neg ? -v : v; b[i] = 0;
    do { b[--i] = '0' + x % 10; x /= 10; } while (x);
    if (neg) b[--i] = '-';
    out(b + i);
}
static int fails;
static void result(const char *name, int ok, const char *detail) {
    out("LINUX-TEST: "); out(name); out(ok ? " ok" : " FAIL"); if (detail) { out(" "); out(detail); } out("\n");
    if (!ok) fails++;
}
static int streq(const char *a, const char *b) { while (*a && *a == *b) { a++; b++; } return *a == *b; }
static int contains(const char *h, u64 n, const char *needle) {
    for (u64 i = 0; i < n; i++) { u64 j = 0; while (needle[j] && i + j < n && h[i + j] == needle[j]) j++; if (!needle[j]) return 1; }
    return 0;
}
static void *memset_(void *d, int c, u64 n) { u8 *p = d; while (n--) *p++ = c; return d; }

struct timespec { i64 sec; i64 nsec; };
struct utsname { char sysname[65], nodename[65], release[65], version[65], machine[65], domain[65]; };
struct stat { u64 dev, ino, nlink; u32 mode, uid, gid, pad; u64 rdev; i64 size, blksize, blocks; u64 at[2], mt[2], ct[2]; i64 unused[3]; };
struct sockaddr_in { u16 family; u16 port; u32 addr; u8 zero[8]; };
struct epoll_event { u32 events; u64 data; } __attribute__((packed));
struct iovec { void *base; u64 len; };

static i64 now_ns(void) { struct timespec t; SC(SYS_clock_gettime, 1, &t); return t.sec * 1000000000 + t.nsec; }


static int ep2;
/* fd が読める・書けるようになるまで待つ（最大 ms ミリ秒）。準備できれば 1 */
static int wait_fd(i64 fd, u32 what, int ms) {
    struct epoll_event ev = {what, (u64)fd};
    SC(SYS_epoll_ctl, ep2, 1 /* ADD */, fd, &ev);
    struct epoll_event got[1];
    i64 n = SC(SYS_epoll_wait, ep2, got, 1, ms);
    SC(SYS_epoll_ctl, ep2, 2 /* DEL */, fd, &ev);
    return n > 0;
}
static int write_all(i64 fd, const char *p, u64 n) {
    u64 done = 0;
    while (done < n) {
        i64 w = SC(SYS_write, fd, p + done, n - done);
        if (w > 0) { done += w; continue; }
        if (w == -EAGAIN || w == 0) { if (!wait_fd(fd, 4 /* EPOLLOUT */, 5000)) return 0; continue; }
        return 0;
    }
    return 1;
}
static void outx(const char *s, u64 n) { SC(SYS_write, 1, s, n); }
static u64 utoa(u64 v, char *b) { char t[24]; int i = 0; do { t[i++] = '0' + v % 10; v /= 10; } while (v); for (int k = 0; k < i; k++) b[k] = t[i - 1 - k]; return i; }

static int served, quit;

static void serve(i64 c) {
    char req[2048];
    u64 n = 0;
    while (n < sizeof req - 1) {
        i64 g = SC(SYS_read, c, req + n, sizeof req - 1 - n);
        if (g > 0) { n += g; if (contains(req, n, "\r\n\r\n")) break; continue; }
        if (g == -EAGAIN) { if (!wait_fd(c, 1, 5000)) break; continue; }
        break;
    }
    char path[300];
    u64 pl = 0;
    for (const char *p = "/srv/www"; *p; p++) path[pl++] = *p;
    const char *status = "404 Not Found";
    i64 f = -1;
    struct stat st; st.size = 0;
    if (n > 5 && req[0] == 'G' && req[1] == 'E' && req[2] == 'T' && req[3] == ' ') {
        u64 i = 4;
        while (i < n && req[i] != ' ' && pl < sizeof path - 12) path[pl++] = req[i++];
        path[pl] = 0;
        if (pl == 9) { const char *ix = "index.html"; for (int k = 0; ix[k]; k++) path[pl++] = ix[k]; path[pl] = 0; }
        if (streq(path + 8, "/quit")) { status = "200 OK"; quit = 1; }
        else if (contains(path, pl, "..")) status = "403 Forbidden";
        else {
            f = SC(SYS_openat, AT_FDCWD, path, 0);
            if (f >= 0 && SC(SYS_fstat, f, &st) == 0) status = "200 OK"; else { if (f >= 0) SC(SYS_close, f); f = -1; }
        }
    } else status = "400 Bad Request";
    char hdr[256]; u64 h = 0;
    const char *a = "HTTP/1.0 "; while (*a) hdr[h++] = *a++;
    for (const char *p = status; *p; p++) hdr[h++] = *p;
    a = "\r\nServer: kura-test\r\nConnection: close\r\nContent-Length: "; while (*a) hdr[h++] = *a++;
    h += utoa(f >= 0 ? (u64)st.size : (quit ? 4 : 0), hdr + h);
    a = "\r\n\r\n"; while (*a) hdr[h++] = *a++;
    int ok = write_all(c, hdr, h);
    i64 sent = 0;
    if (ok && f >= 0) {
        i64 off = 0;
        while (off < st.size) {
            i64 w = SC(SYS_sendfile, c, f, &off, st.size - off);
            if (w > 0) { sent += w; continue; }
            if (w == -EAGAIN || w == 0) { if (!wait_fd(c, 4, 5000)) break; continue; }
            break;
        }
    }
    if (quit) write_all(c, "bye\n", 4);
    if (f >= 0) SC(SYS_close, f);
    /* 送信側を閉じ、相手が閉じるのを待ってから閉じる（データを RST で失わないように） */
    SC(SYS_shutdown, c, 1);
    for (int k = 0; k < 50; k++) {
        char d[256];
        i64 g = SC(SYS_read, c, d, sizeof d);
        if (g == 0 || (g < 0 && g != -EAGAIN)) break;
        if (g == -EAGAIN && !wait_fd(c, 1, 100)) break;
    }
    SC(SYS_close, c);
    served++;
    out("HTTPD: "); outx(status, 3); out(" "); outx(path + 8, pl - 8); out(" "); outn(sent); out(" bytes\n");
}

void _start_c(void) {
    ep2 = SC(SYS_epoll_create1, 0);
    i64 ls = SC(SYS_socket, 2, 1 | 0x800, 0);
    int one = 1;
    SC(SYS_setsockopt, ls, 1, 2, &one, 4);
    struct sockaddr_in sa = {2, (u16)((80 >> 8) | ((80 & 0xff) << 8)), 0, {0}};
    i64 rb = SC(SYS_bind, ls, &sa, sizeof sa);
    i64 rl = SC(SYS_listen, ls, 16);
    if (rb != 0 || rl != 0) { out("HTTPD: cannot listen on port 80 ("); outn(rb); out(", "); outn(rl); out(")\n"); SC(SYS_exit_group, 1); }
    i64 ep = SC(SYS_epoll_create1, 0);
    struct epoll_event ev = {1, 0};
    SC(SYS_epoll_ctl, ep, 1, ls, &ev);
    out("HTTPD: listening on port 80\n");
    while (!quit) {
        struct epoll_event evs[4];
        i64 ne = SC(SYS_epoll_wait, ep, evs, 4, 1000);
        if (ne <= 0) continue;
        for (;;) {
            u8 peer[16]; u32 plen = 16;
            i64 c = SC(SYS_accept4, ls, peer, &plen, 0x800);
            if (c < 0) break;
            serve(c);
            if (quit) break;
        }
    }
    SC(SYS_close, ls);
    out("HTTPD: served "); outn(served); out(" request(s), exiting\n");
    SC(SYS_exit_group, 0);
    for (;;) {}
}

__asm__(".globl _start\n_start:\n xorq %rbp, %rbp\n andq $-16, %rsp\n callq _start_c\n hlt\n");

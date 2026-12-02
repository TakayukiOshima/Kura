/* Kura の Linux 互換レイヤの試験用プログラム（詳細設計書 9.3、T-12）。
 * libc を使わない静的な x86-64 Linux 実行ファイルで、同じバイナリを Linux 上と Kura 上で動かして結果を比べる。
 * 試験ごとに "LINUX-TEST: <名前> ok|FAIL ..." を出し、最後に "LINUX-TEST: done, <n> failure(s)" を出す。
 * ネットワークはループバック（同じプロセスの中のクライアントとサーバ）。待受ポートは 8080（Kura ではポリシーで許可）。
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
    SYS_pwrite64 = 18, SYS_fsync = 74, SYS_ftruncate = 77, SYS_rename = 82, SYS_mkdir = 83, SYS_rmdir = 84, SYS_unlink = 87,
};
#define AT_FDCWD (-100)
#define EAGAIN 11
#define EACCES 13
#define EPERM 1
#define EINPROGRESS 115
#define ENOSYS 38
#define EROFS 30
#define ENOENT 2
#define EEXIST 17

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

/* ---- スレッド（clone）：子は新しいスタックで fn(arg) を呼んで exit する ---- */
static i64 clone_thread(void (*fn)(void *), void *arg, void *stack_top, i32 *ptid, i32 *ctid) {
    u64 flags = 0x100 | 0x200 | 0x400 | 0x800 | 0x10000 | 0x40000 | 0x100000 | 0x200000; /* VM FS FILES SIGHAND THREAD SYSVSEM PARENT_SETTID CHILD_CLEARTID */
    u64 *sp = (u64 *)stack_top;
    *--sp = (u64)arg;
    *--sp = (u64)fn;
    i64 ret;
    register i64 r10 __asm__("r10") = (i64)ctid;
    register i64 r8 __asm__("r8") = 0;
    __asm__ volatile(
        "syscall\n"
        "testq %%rax, %%rax\n"
        "jnz 1f\n"
        "popq %%rax\n"      /* fn */
        "popq %%rdi\n"      /* arg */
        "andq $-16, %%rsp\n"
        "callq *%%rax\n"
        "movq $60, %%rax\n"
        "xorq %%rdi, %%rdi\n"
        "syscall\n"
        "1:\n"
        : "=a"(ret)
        : "a"((i64)SYS_clone), "D"(flags), "S"(sp), "d"(ptid), "r"(r10), "r"(r8)
        : "rcx", "r11", "memory");
    return ret;
}
static volatile i32 flag;
static void child(void *arg) {
    *(volatile u64 *)arg = 42;
    flag = 1;
    SC(SYS_futex, &flag, 1 /* FUTEX_WAKE */, 1);
}

/* ---- io_uring ---- */
struct io_sqring_offsets { u32 head, tail, ring_mask, ring_entries, flags, dropped, array, resv1; u64 user_addr; };
struct io_cqring_offsets { u32 head, tail, ring_mask, ring_entries, overflow, cqes, flags, resv1; u64 user_addr; };
struct io_uring_params { u32 sq_entries, cq_entries, flags, sq_thread_cpu, sq_thread_idle, features, wq_fd, resv[3]; struct io_sqring_offsets sq_off; struct io_cqring_offsets cq_off; };
struct sqe { u8 opcode, flags; u16 ioprio; i32 fd; u64 off, addr; u32 len, rw_flags; u64 user_data; u64 pad[3]; };
struct cqe { u64 user_data; i32 res; u32 flags; };

static char filebuf[4096];

void _start_c(void) {
    out("hello from a static Linux binary\n");
    struct utsname u;
    i64 r = SC(SYS_uname, &u);
    int on_kura = contains(u.release, 65, "kura");
    result("uname", r == 0 && streq(u.sysname, "Linux"), u.release);
    result("getpid", SC(SYS_getpid, 0) > 0, 0);

    /* 時刻とスリープ */
    i64 t0 = now_ns();
    struct timespec ts = {0, 10000000};
    SC(SYS_nanosleep, &ts, 0);
    i64 dt = now_ns() - t0;
    result("clock_gettime+nanosleep", dt >= 9000000 && dt < 2000000000, 0);

    /* 乱数 */
    u8 rnd[16]; memset_(rnd, 0, 16);
    r = SC(SYS_getrandom, rnd, 16, 0);
    int nz = 0; for (int i = 0; i < 16; i++) nz |= rnd[i];
    result("getrandom", r == 16 && nz, 0);

    /* brk・mmap・mprotect（W^X） */
    u64 b0 = SC(SYS_brk, 0);
    u64 b1 = SC(SYS_brk, b0 + 65536);
    int brk_ok = b1 == b0 + 65536;
    if (brk_ok) { ((volatile u8 *)b0)[65535] = 7; brk_ok = ((volatile u8 *)b0)[65535] == 7; }
    result("brk", brk_ok, 0);
    u8 *m = (u8 *)SC(SYS_mmap, 0, 65536, 3 /* RW */, 0x22 /* PRIVATE|ANON */, -1, 0);
    int mm_ok = (i64)m > 0;
    if (mm_ok) { for (int i = 0; i < 65536; i += 4096) m[i] = (u8)i; for (int i = 0; i < 65536; i += 4096) if (m[i] != (u8)i) mm_ok = 0; }
    i64 wx = SC(SYS_mprotect, m, 4096, 7 /* RWX */);
    result("mmap", mm_ok && SC(SYS_munmap, m, 65536) == 0, 0);
    if (on_kura) result("wx", wx == -EACCES, "writable+executable mappings are refused (W^X)");
    else { out("LINUX-TEST: wx (host allows RWX: "); outn(wx); out(")\n"); }

    /* ファイル */
    i64 fd = SC(SYS_openat, AT_FDCWD, "/srv/www/index.html", 0);
    struct stat st; memset_(&st, 0, sizeof st);
    SC(SYS_fstat, fd, &st);
    i64 n = SC(SYS_read, fd, filebuf, 6);
    i64 off = SC(SYS_lseek, fd, 0, 1 /* SEEK_CUR */);
    char pb[4]; i64 pn = SC(SYS_pread64, fd, pb, 4, 1);
    result("openat+fstat+read+lseek+pread64", fd >= 0 && st.size > 20 && n == 6 && contains(filebuf, 6, "<html") && off == 6 && pn == 4 && pb[0] == 'h', 0);
    i64 bad = SC(SYS_openat, AT_FDCWD, "/srv/www/../../etc/passwd", 0);
    if (on_kura) result("path-escape", bad == -EACCES, "../ outside the published directory is refused");
    else { if (bad >= 0) SC(SYS_close, bad); out("LINUX-TEST: path-escape (host: no policy)\n"); }
    i64 dfd = SC(SYS_openat, AT_FDCWD, "/srv/www", 0x10000 /* O_DIRECTORY */);
    char dents[1024];
    i64 dn = SC(SYS_getdents64, dfd, dents, sizeof dents);
    result("getdents64", dfd >= 0 && dn > 0 && contains(dents, dn, "index.html"), 0);
    SC(SYS_close, dfd);

    /* 書き込めるファイルシステム（/data、virtio-blk の上の KuraFS）。Linux 上では /data がないので Kura でだけ試す */
    if (on_kura) {
        i64 md = SC(SYS_mkdir, "/data/t", 0755);
        i64 md2 = SC(SYS_mkdir, "/data/t", 0755);
        i64 wf = SC(SYS_openat, AT_FDCWD, "/data/t/hello.txt", 0x41 | 0x200 /* WRONLY|CREAT|TRUNC */, 0644);
        const char *msg = "hello, kura disk\n";
        i64 w1 = SC(SYS_write, wf, msg, 17);
        i64 w2 = SC(SYS_pwrite64, wf, "KURA", 4, 7);
        i64 fs = SC(SYS_fsync, wf);
        SC(SYS_close, wf);
        i64 rf = SC(SYS_openat, AT_FDCWD, "/data/t/hello.txt", 0);
        char rb2[64]; memset_(rb2, 0, sizeof rb2);
        i64 rn2 = SC(SYS_read, rf, rb2, sizeof rb2);
        struct stat s2; SC(SYS_fstat, rf, &s2);
        SC(SYS_close, rf);
        result("disk: mkdir+create+write+pwrite+fsync+read", md == 0 && md2 == -EEXIST && wf >= 0 && w1 == 17 && w2 == 4 && fs == 0 && rn2 == 17 && contains(rb2, 17, "hello, KURA disk") && s2.size == 17, 0);
        /* 追記・切り詰め・名前の変更・一覧・削除 */
        i64 af = SC(SYS_openat, AT_FDCWD, "/data/t/hello.txt", 0x401 /* WRONLY|APPEND */);
        i64 w3 = SC(SYS_write, af, "more\n", 5);
        i64 tr = SC(SYS_ftruncate, af, 10);
        SC(SYS_close, af);
        i64 rnm = SC(SYS_rename, "/data/t/hello.txt", "/data/t/renamed.txt");
        i64 gone = SC(SYS_openat, AT_FDCWD, "/data/t/hello.txt", 0);
        i64 dfd2 = SC(SYS_openat, AT_FDCWD, "/data/t", 0x10000);
        char dents2[512];
        i64 dn2 = SC(SYS_getdents64, dfd2, dents2, sizeof dents2);
        SC(SYS_close, dfd2);
        struct stat s3; i64 rf2 = SC(SYS_openat, AT_FDCWD, "/data/t/renamed.txt", 0); SC(SYS_fstat, rf2, &s3); SC(SYS_close, rf2);
        i64 rmne = SC(SYS_rmdir, "/data/t");
        i64 ul = SC(SYS_unlink, "/data/t/renamed.txt");
        i64 rm = SC(SYS_rmdir, "/data/t");
        result("disk: append+ftruncate+rename+getdents+unlink+rmdir", w3 == 5 && tr == 0 && rnm == 0 && gone == -ENOENT && dn2 > 0 && contains(dents2, dn2, "renamed.txt") && s3.size == 10 && rmne == -39 && ul == 0 && rm == 0, 0);
        /* 署名済みの /srv/www には書けない */
        i64 ro = SC(SYS_openat, AT_FDCWD, "/srv/www/index.html", 1 /* WRONLY */);
        result("disk: /srv/www stays read-only", ro == -EROFS, 0);
        /* 残しておくファイル（QEMU の終了後にホストがディスクの中身を確かめる） */
        i64 kf = SC(SYS_openat, AT_FDCWD, "/data/linux.txt", 0x41 | 0x200, 0644);
        SC(SYS_write, kf, "written by a static Linux binary on Kura\n", 41);
        SC(SYS_fsync, kf);
        SC(SYS_close, kf);
    }

    /* writev */
    struct iovec iov[2] = {{"LINUX-TEST: writev ", 19}, {"ok\n", 3}};
    r = SC(SYS_writev, 1, iov, 2);
    if (r != 22) result("writev", 0, 0);

    /* ソケット・epoll・accept4・sendfile（ループバック） */
    i64 ls = SC(SYS_socket, 2, 1 | 0x800 /* STREAM|NONBLOCK */, 0);
    int one = 1;
    SC(SYS_setsockopt, ls, 1, 2 /* SO_REUSEADDR */, &one, 4);
    struct sockaddr_in sa = {2, (u16)((8080 >> 8) | ((8080 & 0xff) << 8)), 0x0100007f, {0}};
    i64 rb = SC(SYS_bind, ls, &sa, sizeof sa);
    i64 rl = SC(SYS_listen, ls, 16);
    i64 cs = SC(SYS_socket, 2, 1 | 0x800, 0);
    i64 rc = SC(SYS_connect, cs, &sa, sizeof sa);
    i64 ep = SC(SYS_epoll_create1, 0);
    struct epoll_event ev = {1 /* EPOLLIN */, 1};
    SC(SYS_epoll_ctl, ep, 1 /* ADD */, ls, &ev);
    struct epoll_event evs[4];
    i64 ne = SC(SYS_epoll_wait, ep, evs, 4, 2000);
    i64 as = SC(SYS_accept4, ls, 0, 0, 0x800);
    result("socket+bind+listen+connect+epoll+accept4", rb == 0 && rl == 0 && (rc == 0 || rc == -EINPROGRESS) && ne == 1 && evs[0].data == 1 && as >= 0, 0);
    const char *req = "GET /index.html HTTP/1.0\r\n\r\n";
    SC(SYS_sendto, cs, req, 28, 0, 0, 0);
    struct epoll_event ev2 = {1, 2};
    SC(SYS_epoll_ctl, ep, 1, as, &ev2);
    ne = SC(SYS_epoll_wait, ep, evs, 4, 2000);
    char rq[256];
    i64 rn = SC(SYS_recvfrom, as, rq, sizeof rq, 0, 0, 0);
    i64 ff = SC(SYS_openat, AT_FDCWD, "/srv/www/index.html", 0);
    const char *hdr = "HTTP/1.0 200 OK\r\nContent-Type: text/html\r\n\r\n";
    u64 hl = 0; while (hdr[hl]) hl++;
    SC(SYS_write, as, hdr, hl);
    i64 sent = SC(SYS_sendfile, as, ff, 0, st.size);
    SC(SYS_close, ff);
    SC(SYS_shutdown, as, 1 /* SHUT_WR */);
    SC(SYS_close, as);
    /* クライアント：EOF まで読む */
    static char resp[8192];
    i64 total = 0;
    struct epoll_event ev3 = {1, 3};
    SC(SYS_epoll_ctl, ep, 1, cs, &ev3);
    for (int k = 0; k < 200; k++) {
        i64 g = SC(SYS_read, cs, resp + total, sizeof resp - total);
        if (g > 0) { total += g; continue; }
        if (g == 0) break;
        if (g != -EAGAIN) break;
        SC(SYS_epoll_wait, ep, evs, 4, 100);
    }
    result("http over loopback (recvfrom+write+sendfile+shutdown)", ne >= 1 && rn == 28 && contains(rq, rn, "GET /index.html") && sent == st.size && contains(resp, total, "200 OK") && contains(resp, total, "<html"), 0);
    SC(SYS_close, cs); SC(SYS_close, ls); SC(SYS_close, ep);

    /* io_uring：READ と NOP、対象外の操作（FALLOCATE）は ENOSYS（Kura） */
    struct io_uring_params p; memset_(&p, 0, sizeof p);
    i64 ring = SC(SYS_io_uring_setup, 8, &p);
    if (ring < 0) {
        result("io_uring", 0, "setup failed");
    } else {
        u64 sqsz = p.sq_off.array + p.sq_entries * 4, cqsz = p.cq_off.cqes + p.cq_entries * sizeof(struct cqe);
        u64 rsz = sqsz > cqsz ? sqsz : cqsz;
        u8 *sq = (u8 *)SC(SYS_mmap, 0, rsz, 3, 0x8001 /* SHARED|POPULATE */, ring, 0);
        u8 *cq = (p.features & 1) ? sq : (u8 *)SC(SYS_mmap, 0, cqsz, 3, 0x8001, ring, 0x8000000);
        struct sqe *sqes = (struct sqe *)SC(SYS_mmap, 0, p.sq_entries * sizeof(struct sqe), 3, 0x8001, ring, 0x10000000);
        u32 *stail = (u32 *)(sq + p.sq_off.tail), *smask = (u32 *)(sq + p.sq_off.ring_mask), *sarr = (u32 *)(sq + p.sq_off.array);
        i64 f2 = SC(SYS_openat, AT_FDCWD, "/srv/www/index.html", 0);
        static char ubuf[64];
        u32 t = *stail;
        struct sqe *e;
        e = &sqes[t & *smask]; memset_(e, 0, sizeof *e); e->opcode = 22 /* READ */; e->fd = f2; e->addr = (u64)ubuf; e->len = 20; e->user_data = 101; sarr[t & *smask] = t & *smask; t++;
        e = &sqes[t & *smask]; memset_(e, 0, sizeof *e); e->opcode = 0 /* NOP */; e->user_data = 102; sarr[t & *smask] = t & *smask; t++;
        e = &sqes[t & *smask]; memset_(e, 0, sizeof *e); e->opcode = 17 /* FALLOCATE */; e->fd = f2; e->user_data = 103; sarr[t & *smask] = t & *smask; t++;
        __atomic_store_n(stail, t, __ATOMIC_RELEASE);
        i64 sub = SC(SYS_io_uring_enter, ring, 3, 3, 1 /* GETEVENTS */, 0, 0);
        u32 *chead = (u32 *)(cq + p.cq_off.head), *ctail = (u32 *)(cq + p.cq_off.tail), *cmask = (u32 *)(cq + p.cq_off.ring_mask);
        struct cqe *cqes = (struct cqe *)(cq + p.cq_off.cqes);
        i64 rd = -999, nop = -999, fa = -999;
        u32 h = *chead;
        while (h != __atomic_load_n(ctail, __ATOMIC_ACQUIRE)) {
            struct cqe *c = &cqes[h & *cmask];
            if (c->user_data == 101) rd = c->res;
            if (c->user_data == 102) nop = c->res;
            if (c->user_data == 103) fa = c->res;
            h++;
        }
        __atomic_store_n(chead, h, __ATOMIC_RELEASE);
        result("io_uring read+nop", sub == 3 && rd == 20 && contains(ubuf, 20, "<html") && nop == 0, 0);
        if (on_kura) result("io_uring unsupported op", fa == -ENOSYS, "FALLOCATE completes with -ENOSYS");
        else { out("LINUX-TEST: io_uring unsupported op (host result "); outn(fa); out(")\n"); }
        SC(SYS_close, f2); SC(SYS_close, ring);
    }

    /* スレッド（clone）と futex */
    u8 *stk = (u8 *)SC(SYS_mmap, 0, 65536, 3, 0x22, -1, 0);
    static volatile u64 shared;
    static i32 ptid, ctid;
    ctid = 1;
    i64 tid = clone_thread(child, (void *)&shared, stk + 65536, &ptid, &ctid);
    for (int k = 0; k < 1000 && !flag; k++) SC(SYS_futex, &flag, 0 /* WAIT */, 0, 0);
    /* 子の終了：CHILD_CLEARTID で ctid が 0 になり futex で起こされる */
    for (int k = 0; k < 1000 && __atomic_load_n(&ctid, __ATOMIC_ACQUIRE) != 0; k++) {
        i32 v = __atomic_load_n(&ctid, __ATOMIC_ACQUIRE);
        if (v) { struct timespec to = {0, 10000000}; SC(SYS_futex, &ctid, 0, v, &to); }
    }
    result("clone+futex", tid > 0 && flag == 1 && shared == 42 && ptid == tid && ctid == 0, 0);

    /* 対象外の syscall：ENOSYS（Kura では監査ログにも記録される） */
    result("unknown syscall", SC(999, 0) == -ENOSYS, 0);
    if (on_kura) result("fork", SC(SYS_fork, 0) == -ENOSYS, "fork is not provided (attack surface)");

    out("LINUX-TEST: done, "); outn(fails); out(" failure(s)\n");
    SC(SYS_exit_group, fails ? 1 : 0);
    for (;;) {}
}

__asm__(".globl _start\n_start:\n xorq %rbp, %rbp\n andq $-16, %rsp\n callq _start_c\n hlt\n");

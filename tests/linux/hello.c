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
    SYS_rt_sigaction = 13, SYS_rt_sigprocmask = 14, SYS_rt_sigpending = 127, SYS_kill = 62, SYS_tgkill = 234, SYS_alarm = 37,
    SYS_pause = 34, SYS_pipe2 = 293, SYS_eventfd2 = 290, SYS_socketpair = 53, SYS_poll = 7, SYS_select = 23, SYS_statx = 332,
    SYS_getcwd = 79, SYS_chdir = 80, SYS_getsockname = 51, SYS_umask = 95, SYS_getresuid = 118, SYS_sysinfo = 99,
    SYS_pwrite64 = 18, SYS_fsync = 74, SYS_ftruncate = 77, SYS_rename = 82, SYS_mkdir = 83, SYS_rmdir = 84, SYS_unlink = 87,
    SYS_vfork = 58, SYS_execve = 59, SYS_wait4 = 61, SYS_getppid = 110,
    SYS_dup = 32, SYS_sendmsg = 46, SYS_recvmsg = 47, SYS_getrlimit = 97,
    SYS_link = 86, SYS_linkat = 265,
    SYS_sched_setaffinity = 203, SYS_sched_getaffinity = 204, SYS_getcpu = 309, SYS_move_pages = 279,
    SYS_stat = 4, SYS_lstat = 6, SYS_access = 21, SYS_symlink = 88, SYS_readlink = 89, SYS_chmod = 90, SYS_chown = 92,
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
#define EINTR 4
#define ELOOP 40
#define EXDEV 18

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
struct sockaddr_in6 { u16 family; u16 port; u32 flow; u8 addr[16]; u32 scope; };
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

/* ---- シグナル：rt_sigaction の構造体（カーネルの形）と、ハンドラから戻るための sa_restorer ---- */
struct ksigaction { void *handler; u64 flags; void (*restorer)(void); u64 mask; };
struct ksiginfo { i32 signo, errno_, code, pad; u64 addr; u64 rest[14]; };
#define SA_SIGINFO 4
#define SA_RESTORER 0x04000000
void restore_rt(void);
__asm__(".globl restore_rt\nrestore_rt:\n movq $15, %rax\n syscall\n");
static volatile int got_sig, got_sig2, got_alrm;
static volatile u64 segv_addr;
static void on_usr(int s, struct ksiginfo *si, void *uc) { got_sig = s * 100 + si->signo; (void)uc; }
static void on_usr2(int s, struct ksiginfo *si, void *uc) { got_sig2 = s; (void)si; (void)uc; }
static void on_alrm(int s, struct ksiginfo *si, void *uc) { got_alrm = s; (void)si; (void)uc; }
static void on_segv(int s, struct ksiginfo *si, void *uc) {
    /* 書けなかったページを書けるようにして戻る（同じ命令がもう一度実行されて成功する） */
    segv_addr = si->addr;
    SC(SYS_mprotect, si->addr & ~4095UL, 4096, 3);
    (void)s; (void)uc;
}
/* ---- 計算中（syscall なし）のスレッドへのシグナルと、ハンドラの前後の FPU・SSE の状態 ---- */
static inline u64 rdtsc_(void) { u32 lo, hi; __asm__ volatile("rdtsc" : "=a"(lo), "=d"(hi)); return ((u64)hi << 32) | lo; }
static volatile int spin_hit;
static volatile u32 h_mxcsr_in, uc_mxcsr;
static volatile u64 uc_xmm0;
static volatile int uc_fp_ok;
static u64 xin[32] __attribute__((aligned(16))), xout[32] __attribute__((aligned(16)));
static void on_alrm_fpu(int s, struct ksiginfo *si, void *uc) {
    u32 m;
    __asm__ volatile("stmxcsr %0" : "=m"(m));
    h_mxcsr_in = m;
    /* uc_mcontext は ucontext の 40 バイト目、fpregs（FXSAVE の形）は gregs の後の 23 番目のワード */
    u64 fp = *(u64 *)((u8 *)uc + 40 + 23 * 8);
    if (fp) { uc_mxcsr = *(u32 *)(fp + 24); uc_xmm0 = *(u64 *)(fp + 160); uc_fp_ok = 1; }
    /* ハンドラの中で FPU の状態を壊す（戻った後の処理に漏れてはいけない） */
    u32 rz = 0x7F80;
    __asm__ volatile("ldmxcsr %0\n"
                     "pcmpeqd %%xmm0, %%xmm0\n pcmpeqd %%xmm1, %%xmm1\n pcmpeqd %%xmm2, %%xmm2\n pcmpeqd %%xmm3, %%xmm3\n"
                     "pcmpeqd %%xmm4, %%xmm4\n pcmpeqd %%xmm5, %%xmm5\n pcmpeqd %%xmm6, %%xmm6\n pcmpeqd %%xmm7, %%xmm7\n"
                     "pcmpeqd %%xmm8, %%xmm8\n pcmpeqd %%xmm9, %%xmm9\n pcmpeqd %%xmm10, %%xmm10\n pcmpeqd %%xmm11, %%xmm11\n"
                     "pcmpeqd %%xmm12, %%xmm12\n pcmpeqd %%xmm13, %%xmm13\n pcmpeqd %%xmm14, %%xmm14\n pcmpeqd %%xmm15, %%xmm15\n"
                     :: "m"(rz) : "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11",
                        "xmm12", "xmm13", "xmm14", "xmm15");
    spin_hit = s;
    (void)si;
}
/* XMM0〜15 に xin を入れ、MXCSR を 0x3F80（切り下げ）にして、spin_hit が立つまで（最大 lim サイクル）syscall なしで回る。
   回り終えた XMM を xout に、MXCSR を返す */
static u32 spin_with_fpu(u64 lim) {
    u32 m3 = 0x3F80, mo = 0, m0 = 0x1F80;
    __asm__ volatile(
        "ldmxcsr %[m3]\n"
        "movdqa 0(%[in]), %%xmm0\n movdqa 16(%[in]), %%xmm1\n movdqa 32(%[in]), %%xmm2\n movdqa 48(%[in]), %%xmm3\n"
        "movdqa 64(%[in]), %%xmm4\n movdqa 80(%[in]), %%xmm5\n movdqa 96(%[in]), %%xmm6\n movdqa 112(%[in]), %%xmm7\n"
        "movdqa 128(%[in]), %%xmm8\n movdqa 144(%[in]), %%xmm9\n movdqa 160(%[in]), %%xmm10\n movdqa 176(%[in]), %%xmm11\n"
        "movdqa 192(%[in]), %%xmm12\n movdqa 208(%[in]), %%xmm13\n movdqa 224(%[in]), %%xmm14\n movdqa 240(%[in]), %%xmm15\n"
        "rdtsc\n shlq $32, %%rdx\n orq %%rdx, %%rax\n leaq (%%rax, %[lim]), %%r8\n"
        "1: cmpl $0, %[hit]\n jne 2f\n rdtsc\n shlq $32, %%rdx\n orq %%rdx, %%rax\n cmpq %%r8, %%rax\n jb 1b\n"
        "2: movdqa %%xmm0, 0(%[out])\n movdqa %%xmm1, 16(%[out])\n movdqa %%xmm2, 32(%[out])\n movdqa %%xmm3, 48(%[out])\n"
        "movdqa %%xmm4, 64(%[out])\n movdqa %%xmm5, 80(%[out])\n movdqa %%xmm6, 96(%[out])\n movdqa %%xmm7, 112(%[out])\n"
        "movdqa %%xmm8, 128(%[out])\n movdqa %%xmm9, 144(%[out])\n movdqa %%xmm10, 160(%[out])\n movdqa %%xmm11, 176(%[out])\n"
        "movdqa %%xmm12, 192(%[out])\n movdqa %%xmm13, 208(%[out])\n movdqa %%xmm14, 224(%[out])\n movdqa %%xmm15, 240(%[out])\n"
        "stmxcsr %[mo]\n ldmxcsr %[m0]\n"
        : [mo] "=m"(mo)
        : [m3] "m"(m3), [m0] "m"(m0), [in] "r"(xin), [out] "r"(xout), [hit] "m"(spin_hit), [lim] "r"(lim)
        : "rax", "rdx", "r8", "memory", "cc", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9",
          "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
    return mo;
}
/* ---- AVX（YMM の上位 128 ビット）：XSAVE の形のシグナルフレーム ---- */
static int have_avx(void) {
    u32 a, b, c, d;
    __asm__ volatile("cpuid" : "=a"(a), "=b"(b), "=c"(c), "=d"(d) : "a"(1), "c"(0));
    if (!((c >> 27) & 1) || !((c >> 28) & 1)) return 0;   /* OSXSAVE と AVX */
    u32 lo, hi;
    __asm__ volatile("xgetbv" : "=a"(lo), "=d"(hi) : "c"(0));
    return (lo & 6) == 6;
}
static u64 yin[64] __attribute__((aligned(32))), yout[64] __attribute__((aligned(32)));
static volatile int y_hit, y_xstate, y_flags;
static volatile u64 y_hi0, y_hi15, y_bv;
static void on_alrm_avx(int s, struct ksiginfo *si, void *uc) {
    /* uc_flags の UC_FP_XSTATE、fpstate の fpx_sw_bytes（464 バイト目）、XSAVE のヘッダ（512）、YMM の上位（576）、magic2 */
    y_flags = (int)*(u64 *)uc;
    u8 *fp = (u8 *)*(u64 *)((u8 *)uc + 40 + 23 * 8);
    if (fp && ((u64)fp & 63) == 0 && *(u32 *)(fp + 464) == 0x46505853U && (*(u64 *)(fp + 472) & 4)) {
        u32 xsz = *(u32 *)(fp + 480);
        if (*(u32 *)(fp + 468) == xsz + 4 && *(u32 *)(fp + xsz) == 0x46505845U) y_xstate = 1;
        y_bv = *(u64 *)(fp + 512);
        y_hi0 = *(u64 *)(fp + 576);
        y_hi15 = *(u64 *)(fp + 576 + 15 * 16 + 8);
    }
    /* ハンドラの中で YMM を全部壊す（戻った後の処理に漏れてはいけない） */
    __asm__ volatile("vpcmpeqd %%ymm0, %%ymm0, %%ymm0\n vpcmpeqd %%ymm1, %%ymm1, %%ymm1\n vpcmpeqd %%ymm2, %%ymm2, %%ymm2\n"
                     "vpcmpeqd %%ymm3, %%ymm3, %%ymm3\n vpcmpeqd %%ymm4, %%ymm4, %%ymm4\n vpcmpeqd %%ymm5, %%ymm5, %%ymm5\n"
                     "vpcmpeqd %%ymm6, %%ymm6, %%ymm6\n vpcmpeqd %%ymm7, %%ymm7, %%ymm7\n vpcmpeqd %%ymm8, %%ymm8, %%ymm8\n"
                     "vpcmpeqd %%ymm9, %%ymm9, %%ymm9\n vpcmpeqd %%ymm10, %%ymm10, %%ymm10\n vpcmpeqd %%ymm11, %%ymm11, %%ymm11\n"
                     "vpcmpeqd %%ymm12, %%ymm12, %%ymm12\n vpcmpeqd %%ymm13, %%ymm13, %%ymm13\n vpcmpeqd %%ymm14, %%ymm14, %%ymm14\n"
                     "vpcmpeqd %%ymm15, %%ymm15, %%ymm15\n vzeroupper\n vpcmpeqd %%xmm0, %%xmm0, %%xmm0\n"
                     ::: "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9", "xmm10", "xmm11",
                         "xmm12", "xmm13", "xmm14", "xmm15");
    /* vzeroupper の後にもう一度上位を立てる（AVX の状態を「使用中」にしたまま戻る） */
    __asm__ volatile("vpcmpeqd %%ymm3, %%ymm3, %%ymm3" ::: "xmm3");
    y_hit = s;
    (void)si;
}
/* YMM0〜15 に yin を入れ、y_hit が立つまで syscall なしで回り、回り終えた YMM を yout へ */
static void spin_with_avx(u64 lim) {
    __asm__ volatile(
        "vmovdqa 0(%[in]), %%ymm0\n vmovdqa 32(%[in]), %%ymm1\n vmovdqa 64(%[in]), %%ymm2\n vmovdqa 96(%[in]), %%ymm3\n"
        "vmovdqa 128(%[in]), %%ymm4\n vmovdqa 160(%[in]), %%ymm5\n vmovdqa 192(%[in]), %%ymm6\n vmovdqa 224(%[in]), %%ymm7\n"
        "vmovdqa 256(%[in]), %%ymm8\n vmovdqa 288(%[in]), %%ymm9\n vmovdqa 320(%[in]), %%ymm10\n vmovdqa 352(%[in]), %%ymm11\n"
        "vmovdqa 384(%[in]), %%ymm12\n vmovdqa 416(%[in]), %%ymm13\n vmovdqa 448(%[in]), %%ymm14\n vmovdqa 480(%[in]), %%ymm15\n"
        "rdtsc\n shlq $32, %%rdx\n orq %%rdx, %%rax\n leaq (%%rax, %[lim]), %%r8\n"
        "1: cmpl $0, %[hit]\n jne 2f\n rdtsc\n shlq $32, %%rdx\n orq %%rdx, %%rax\n cmpq %%r8, %%rax\n jb 1b\n"
        "2: vmovdqa %%ymm0, 0(%[out])\n vmovdqa %%ymm1, 32(%[out])\n vmovdqa %%ymm2, 64(%[out])\n vmovdqa %%ymm3, 96(%[out])\n"
        "vmovdqa %%ymm4, 128(%[out])\n vmovdqa %%ymm5, 160(%[out])\n vmovdqa %%ymm6, 192(%[out])\n vmovdqa %%ymm7, 224(%[out])\n"
        "vmovdqa %%ymm8, 256(%[out])\n vmovdqa %%ymm9, 288(%[out])\n vmovdqa %%ymm10, 320(%[out])\n vmovdqa %%ymm11, 352(%[out])\n"
        "vmovdqa %%ymm12, 384(%[out])\n vmovdqa %%ymm13, 416(%[out])\n vmovdqa %%ymm14, 448(%[out])\n vmovdqa %%ymm15, 480(%[out])\n"
        "vzeroupper\n"
        :
        : [in] "r"(yin), [out] "r"(yout), [hit] "m"(y_hit), [lim] "r"(lim)
        : "rax", "rdx", "r8", "memory", "cc", "xmm0", "xmm1", "xmm2", "xmm3", "xmm4", "xmm5", "xmm6", "xmm7", "xmm8", "xmm9",
          "xmm10", "xmm11", "xmm12", "xmm13", "xmm14", "xmm15");
}
/* 別のスレッドで syscall なしに回り、tgkill されたシグナルのハンドラをそのスレッドで動かす */
static volatile int c_started, c_hit;
static volatile i64 c_hit_tid;
static void on_usr_child(int s, struct ksiginfo *si, void *uc) { c_hit_tid = SC(SYS_gettid, 0); c_hit = s; (void)si; (void)uc; }
static void spinner(void *arg) {
    c_started = 1;
    u64 t0 = rdtsc_();
    while (!c_hit && rdtsc_() - t0 < 20000000000UL) {}
    (void)arg;
}
static i64 sigact(int s, void *h) {
    struct ksigaction a = {h, SA_SIGINFO | SA_RESTORER, restore_rt, 0};
    return SC(SYS_rt_sigaction, s, &a, 0, 8);
}
struct pollfd { i32 fd; short events, revents; };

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
        /* シンボリックリンク・モード・所有者（KuraFS）と /tmp（メモリの上の KuraFS） */
        i64 lf = SC(SYS_openat, AT_FDCWD, "/data/lk.txt", 0x41 | 0x200, 0640);
        SC(SYS_write, lf, "linked\n", 7);
        SC(SYS_close, lf);
        i64 sl = SC(SYS_symlink, "lk.txt", "/data/lk");
        char lb[32]; memset_(lb, 0, sizeof lb);
        i64 rl = SC(SYS_readlink, "/data/lk", lb, sizeof lb);
        struct stat ls1, ls2; memset_(&ls1, 0, sizeof ls1); memset_(&ls2, 0, sizeof ls2);
        i64 lst = SC(SYS_lstat, "/data/lk", &ls1);
        i64 sst = SC(SYS_stat, "/data/lk", &ls2);
        i64 nof = SC(SYS_openat, AT_FDCWD, "/data/lk", 0x20000 /* O_NOFOLLOW */);
        result("disk: symlink+readlink+lstat+stat+O_NOFOLLOW", sl == 0 && rl == 6 && contains(lb, 6, "lk.txt") && lst == 0 && (ls1.mode & 0170000) == 0120000 &&
               sst == 0 && ls2.mode == 0100640 && ls2.size == 7 && ls2.uid == 1000 && nof == -ELOOP, 0);
        i64 cm = SC(SYS_chmod, "/data/lk", 0444);
        i64 wro = SC(SYS_openat, AT_FDCWD, "/data/lk.txt", 1);
        i64 ac = SC(SYS_access, "/data/lk.txt", 2 /* W_OK */);
        i64 ar = SC(SYS_access, "/data/lk.txt", 4 /* R_OK */);
        struct stat ms; SC(SYS_stat, "/data/lk.txt", &ms);
        i64 co = SC(SYS_chown, "/data/lk.txt", 0, 0);
        i64 co2 = SC(SYS_chown, "/data/lk.txt", 1000, -1);
        SC(SYS_chmod, "/data/lk.txt", 0644);
        i64 wok = SC(SYS_openat, AT_FDCWD, "/data/lk.txt", 1);
        SC(SYS_close, wok);
        SC(SYS_unlink, "/data/lk");
        SC(SYS_unlink, "/data/lk.txt");
        result("disk: chmod+access+chown (EACCES, not EROFS)", cm == 0 && wro == -EACCES && ac == -EACCES && ar == 0 && ms.mode == 0100444 &&
               co == -EPERM && co2 == 0 && wok >= 0, 0);
        i64 tf = SC(SYS_openat, AT_FDCWD, "/tmp/hello.tmp", 0x42 | 0x200, 0600);
        i64 tw = SC(SYS_write, tf, "temporary\n", 10);
        char tb[16]; i64 tr2 = SC(SYS_pread64, tf, tb, sizeof tb, 0);
        SC(SYS_close, tf);
        struct stat ts; SC(SYS_stat, "/tmp/hello.tmp", &ts);
        i64 xd = SC(SYS_rename, "/tmp/hello.tmp", "/data/hello.tmp");
        i64 tu = SC(SYS_unlink, "/tmp/hello.tmp");
        result("tmpfs: /tmp create+write+read+stat+EXDEV+unlink", tf >= 0 && tw == 10 && tr2 == 10 && contains(tb, 10, "temporary") && ts.mode == 0100600 &&
               xd == -EXDEV && tu == 0, 0);
        /* ハードリンク：同じ inode のもう 1 つの名前（st_nlink 2、同じ st_ino）、元を消しても残る。ディレクトリは EPERM、
           /tmp へは EXDEV、既にある名前は EEXIST */
        SC(SYS_unlink, "/data/hl1.txt"); SC(SYS_unlink, "/data/hl2.txt"); SC(SYS_unlink, "/data/hl3.txt");
        i64 hf = SC(SYS_openat, AT_FDCWD, "/data/hl1.txt", 0x41 | 0x200, 0644);
        SC(SYS_write, hf, "hard\n", 5);
        SC(SYS_close, hf);
        i64 hl = SC(SYS_link, "/data/hl1.txt", "/data/hl2.txt");
        i64 hla = SC(SYS_linkat, AT_FDCWD, "/data/hl1.txt", AT_FDCWD, "/data/hl3.txt", 0);
        struct stat h1, h2; memset_(&h1, 0, sizeof h1); memset_(&h2, 0, sizeof h2);
        SC(SYS_stat, "/data/hl1.txt", &h1);
        SC(SYS_stat, "/data/hl2.txt", &h2);
        i64 hex = SC(SYS_link, "/data/hl1.txt", "/data/hl2.txt");
        i64 hxd = SC(SYS_link, "/data/hl1.txt", "/tmp/hl.txt");
        SC(SYS_mkdir, "/data/hld", 0755);
        i64 hdr = SC(SYS_link, "/data/hld", "/data/hld2");
        SC(SYS_rmdir, "/data/hld");
        i64 hu = SC(SYS_unlink, "/data/hl1.txt");
        SC(SYS_unlink, "/data/hl3.txt");
        char hb[8]; memset_(hb, 0, sizeof hb);
        i64 hr2 = SC(SYS_openat, AT_FDCWD, "/data/hl2.txt", 0);
        i64 hn = SC(SYS_read, hr2, hb, sizeof hb);
        SC(SYS_close, hr2);
        struct stat h3; memset_(&h3, 0, sizeof h3);
        SC(SYS_stat, "/data/hl2.txt", &h3);
        SC(SYS_unlink, "/data/hl2.txt");
        result("disk: hard links (link, linkat, st_nlink, st_ino, EEXIST, EXDEV, EPERM for directories)", hl == 0 && hla == 0 && h1.nlink == 3 && h2.nlink == 3 &&
               h1.ino == h2.ino && hex == -EEXIST && hxd == -EXDEV && hdr == -EPERM && hu == 0 && hn == 5 && contains(hb, 5, "hard") && h3.nlink == 1, 0);
        /* 残しておくファイル（QEMU の終了後にホストがディスクの中身を確かめる） */
        i64 kf = SC(SYS_openat, AT_FDCWD, "/data/linux.txt", 0x41 | 0x200, 0644);
        SC(SYS_write, kf, "written by a static Linux binary on Kura\n", 41);
        SC(SYS_fsync, kf);
        SC(SYS_close, kf);

        /* ファイルの mmap（ページキャッシュ）：MAP_SHARED に書いた内容は pread・別の記述子の MAP_PRIVATE・fork した子から見え、
           pwrite した内容はマップに見える。MAP_PRIVATE に書いても他には見えない。読取専用の記述子では MAP_SHARED に書けない。
           記述子を閉じた後に書いた内容も msync・munmap でファイルに残る（QEMU の終了後にホストが中身を確かめる）。
           Kura では互換レイヤの数（0x4B55 の第 2 引数 1）で、ページを写さずに共有して書き戻したことも確かめる */
        {
            u64 fm0[4] = {0, 0, 0, 0}, fm1[4] = {0, 0, 0, 0};
            i64 fs0 = SC(0x4B55, fm0, 1);
            static char pat[9000];
            for (int i = 0; i < 9000; i++) pat[i] = 'a' + i % 26;
            i64 mf = SC(SYS_openat, AT_FDCWD, "/data/mmap.txt", 0x42 | 0x200 /* RDWR|CREAT|TRUNC */, 0644);
            i64 mw = SC(SYS_write, mf, pat, 9000);
            char *p = (char *)SC(SYS_mmap, 0, 12288, 3, 1 /* MAP_SHARED */, mf, 0);
            int okp = (u64)p < (u64)-4096;
            if (okp) { const char *t = "shared write"; for (int i = 0; i < 12; i++) p[i] = t[i]; p[5000] = 'Z'; }
            char rb[16] = {0}, z = 0;
            i64 r1 = SC(SYS_pread64, mf, rb, 12, 0);
            i64 r2 = SC(SYS_pread64, mf, &z, 1, 5000);
            i64 rf = SC(SYS_openat, AT_FDCWD, "/data/mmap.txt", 0);
            char *q = (char *)SC(SYS_mmap, 0, 8192, 1, 2 /* MAP_PRIVATE */, rf, 0);
            int okq = (u64)q < (u64)-4096 && contains(q, 12, "shared write") && q[5000] == 'Z';
            i64 pw = SC(SYS_pwrite64, mf, "via-pwrite", 10, 100);
            int seen = okp && okq && contains(p + 100, 10, "via-pwrite") && contains(q + 100, 10, "via-pwrite");
            char *pv = (char *)SC(SYS_mmap, 0, 4096, 3, 2 /* MAP_PRIVATE */, mf, 0);
            int okv = (u64)pv < (u64)-4096;
            if (okv) pv[0] = 'P';
            char c0 = 0;
            SC(SYS_pread64, mf, &c0, 1, 0);
            int priv = okv && okp && p[0] == 's' && c0 == 's' && pv[1] == 'h';
            i64 wrs = SC(SYS_mmap, 0, 4096, 3, 1, rf, 0);
            char *sro = (char *)SC(SYS_mmap, 0, 4096, 1, 1, rf, 0);
            i64 mpr = (u64)sro < (u64)-4096 ? SC(SYS_mprotect, sro, 4096, 3) : 0;
            /* fork：子が MAP_SHARED に書いたものは親に見え、MAP_PRIVATE に書いたものは見えない */
            i64 fc = SC(SYS_fork, 0);
            if (fc == 0) {
                if (okp) p[200] = 'C';
                if (okv) pv[300] = 'c';
                SC(SYS_exit_group, 0);
            }
            i32 fst = -1;
            i64 fw = SC(SYS_wait4, fc, &fst, 0, 0);
            int forked = fc > 0 && fw == fc && fst == 0 && okp && okv && p[200] == 'C' && pv[300] == pat[300];
            /* 記述子を閉じてもマップは生きている：閉じた後に書き、msync で書き戻す */
            SC(SYS_close, mf);
            SC(SYS_close, rf);
            if (okp) p[1] = 'H';
            i64 ms = okp ? SC(26 /* msync */, p, 12288, 4 /* MS_SYNC */) : -1;
            if (okp) p[2] = 'A';
            SC(SYS_munmap, p, 12288);
            if (okq) SC(SYS_munmap, q, 8192);
            if (okv) SC(SYS_munmap, pv, 4096);
            if ((u64)sro < (u64)-4096) SC(SYS_munmap, sro, 4096);
            char rb2[16] = {0};
            i64 rf2 = SC(SYS_openat, AT_FDCWD, "/data/mmap.txt", 0);
            i64 r3 = SC(SYS_pread64, rf2, rb2, 12, 0);
            struct stat ms2; SC(SYS_fstat, rf2, &ms2);
            SC(SYS_fsync, rf2);
            SC(SYS_close, rf2);
            i64 fs1 = SC(0x4B55, fm1, 1);
            int stats = fs0 == -ENOSYS || (fs0 == 0 && fs1 == 0 && fm1[0] - fm0[0] >= 6 && fm1[1] - fm0[1] >= 3 && fm1[2] - fm0[2] >= 3 && fm1[3] - fm0[3] >= 1);
            if (fs0 == 0) {
                out("LINUX-TEST: info: file mmap: "); outn((i64)(fm1[0] - fm0[0])); out(" pages mapped from the page cache ("); outn((i64)(fm1[1] - fm0[1]));
                out(" already cached), "); outn((i64)(fm1[2] - fm0[2])); out(" written back, "); outn((i64)(fm1[3] - fm0[3])); out(" updated by write\n");
            }
            result("file mmap: MAP_SHARED write-back (pread, other mapping, fork, msync, munmap after close)",
                   mf >= 0 && mw == 9000 && okp && r1 == 12 && contains(rb, 12, "shared write") && r2 == 1 && z == 'Z' && seen && pw == 10 && ms == 0 &&
                   r3 == 12 && contains(rb2, 12, "sHAred write") && ms2.size == 9000 && forked, 0);
            result("file mmap: MAP_PRIVATE copy-on-write and read-only MAP_SHARED (EACCES)", priv && wrs == -EACCES && mpr == -EACCES, 0);
            result("file mmap: pages shared through the page cache", stats, 0);
        }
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

    /* ---- UDP（ループバック）：8080 番に結び付けたソケットと、一時ポートのソケットの間でデータグラムを往復させる ---- */
    {
        struct sockaddr_in us_a = {2, (u16)((8080 >> 8) | ((8080 & 0xff) << 8)), 0x0100007f, {0}};
        i64 us = SC(SYS_socket, 2, 2 /* DGRAM */, 0);
        i64 ub = SC(SYS_bind, us, &us_a, sizeof us_a);
        i64 uc = SC(SYS_socket, 2, 2, 0);
        i64 s1 = SC(SYS_sendto, uc, "ping-udp", 8, 0, &us_a, sizeof us_a);
        struct pollfd pf = {(i32)us, 1, 0};
        i64 pr = SC(SYS_poll, &pf, 1, 2000);
        char ub2[64]; struct sockaddr_in from; u32 fl = sizeof from;
        i64 r1 = SC(SYS_recvfrom, us, ub2, sizeof ub2, 0, &from, &fl);
        i64 s2 = SC(SYS_sendto, us, "pong", 4, 0, &from, fl);
        char ub3[64]; i64 r2 = SC(SYS_recvfrom, uc, ub3, sizeof ub3, 0, 0, 0);
        i64 cn = SC(SYS_connect, uc, &us_a, sizeof us_a);
        i64 w3 = SC(SYS_write, uc, "c2", 2);
        char ub4[8]; i64 r3 = SC(SYS_read, us, ub4, sizeof ub4);
        struct sockaddr_in me; u32 ml = sizeof me;
        SC(SYS_getsockname, uc, &me, &ml);
        result("udp: bind+sendto+poll+recvfrom+connect+write+read", ub == 0 && s1 == 8 && pr == 1 && (pf.revents & 1) && r1 == 8 && contains(ub2, 8, "ping-udp")
               && from.port != 0 && s2 == 4 && r2 == 4 && contains(ub3, 4, "pong") && cn == 0 && w3 == 2 && r3 == 2 && me.port == from.port, 0);
        SC(SYS_close, us); SC(SYS_close, uc);
    }

    /* ---- IPv6（AF_INET6）：::1 の UDP（sockaddr_in6 で送り元を受け取る）と、MTU を越える 3000 バイトのデータグラム ---- */
    {
        struct sockaddr_in6 a6 = {10, (u16)((8080 >> 8) | ((8080 & 0xff) << 8)), 0, {0}, 0};
        a6.addr[15] = 1;
        i64 s6 = SC(SYS_socket, 10, 2 /* DGRAM */, 0);
        if (s6 < 0 && !on_kura) {
            out("LINUX-TEST: udp6 skipped (no IPv6 on this host)\n");
        } else {
            i64 b6 = SC(SYS_bind, s6, &a6, sizeof a6);
            i64 c6 = SC(SYS_socket, 10, 2, 0);
            i64 w6 = SC(SYS_sendto, c6, "v6-udp", 6, 0, &a6, sizeof a6);
            struct pollfd pf6 = {(i32)s6, 1, 0};
            i64 pr6 = SC(SYS_poll, &pf6, 1, 2000);
            char b[64]; struct sockaddr_in6 from6; u32 fl6 = sizeof from6;
            memset_(&from6, 0, sizeof from6);
            i64 r6 = SC(SYS_recvfrom, s6, b, sizeof b, 0, &from6, &fl6);
            int lo = from6.addr[15] == 1;
            for (int k = 0; k < 15; k++) if (from6.addr[k]) lo = 0;
            static char big[3000], big2[3100];
            for (int k = 0; k < 3000; k++) big[k] = (char)(k * 7 + 1);
            i64 w7 = SC(SYS_sendto, s6, big, 3000, 0, &from6, fl6);
            i64 r7 = SC(SYS_recvfrom, c6, big2, sizeof big2, 0, 0, 0);
            int same = r7 == 3000;
            for (int k = 0; same && k < 3000; k++) if (big2[k] != big[k]) same = 0;
            struct sockaddr_in6 me6; u32 ml6 = sizeof me6;
            SC(SYS_getsockname, c6, &me6, &ml6);
            result("udp6: AF_INET6 bind+sendto+recvfrom (sockaddr_in6, ::1) + 3000-byte datagram",
                   b6 == 0 && w6 == 6 && pr6 == 1 && r6 == 6 && contains(b, 6, "v6-udp") && fl6 == sizeof from6 && from6.family == 10 && lo
                   && from6.port != 0 && w7 == 3000 && same && me6.family == 10 && ml6 == sizeof me6 && me6.port == from6.port, 0);
            SC(SYS_close, s6); SC(SYS_close, c6);
        }
    }

    /* ---- シグナル ---- */
    {
        i64 a1 = sigact(10 /* SIGUSR1 */, on_usr);
        volatile u64 keep = 0x1234567890abcdefUL;
        i64 k1 = SC(SYS_kill, SC(SYS_getpid, 0), 10);
        result("signal: sigaction+kill+handler+sigreturn", a1 == 0 && k1 == 0 && got_sig == 1010 && keep == 0x1234567890abcdefUL, 0);
        /* マスク：ブロック中は届かず保留になり、外すと届く */
        sigact(12 /* SIGUSR2 */, on_usr2);
        u64 m = 1UL << 11, old = 0, pend = 0;
        SC(SYS_rt_sigprocmask, 0 /* BLOCK */, &m, &old, 8);
        SC(SYS_tgkill, SC(SYS_getpid, 0), SC(SYS_gettid, 0), 12);
        int before = got_sig2;
        SC(SYS_rt_sigpending, &pend, 8);
        SC(SYS_rt_sigprocmask, 1 /* UNBLOCK */, &m, 0, 8);
        result("signal: sigprocmask+tgkill+sigpending", before == 0 && (pend & m) && got_sig2 == 12, 0);
        /* SIG_IGN：届いても何も起きない */
        struct ksigaction ign = {(void *)1, SA_RESTORER, restore_rt, 0};
        SC(SYS_rt_sigaction, 10, &ign, 0, 8);
        got_sig = 0;
        SC(SYS_kill, SC(SYS_getpid, 0), 10);
        result("signal: SIG_IGN", got_sig == 0, 0);
        /* SIGSEGV：読取専用のページへの書込み → ハンドラが書けるようにして戻ると、同じ書込みが成功する */
        sigact(11, on_segv);
        volatile int *pg = (volatile int *)SC(SYS_mmap, 0, 4096, 1 /* PROT_READ */, 0x22, -1, 0);
        *pg = 5;
        result("signal: SIGSEGV handler fixes the page and resumes", *pg == 5 && segv_addr == (u64)pg, 0);
        /* alarm と pause：1 秒後の SIGALRM で pause が EINTR で戻る */
        sigact(14, on_alrm);
        i64 t0 = now_ns();
        SC(SYS_alarm, 1);
        i64 pz = SC(SYS_pause, 0);
        i64 el = now_ns() - t0;
        result("signal: alarm+pause (EINTR)", pz == -EINTR && got_alrm == 14 && el > 500000000 && el < 3000000000L, 0);
        /* syscall をせずに計算し続けるスレッドにも SIGALRM が届き、ハンドラは初期状態の FPU で始まり、ハンドラが壊した
           XMM・MXCSR は戻った後に元どおり。フレームの fpregs には中断した時点の MXCSR と XMM0 がある */
        for (int i = 0; i < 32; i++) xin[i] = 0x0123456789abcdefUL * (u64)(i + 1) ^ ((u64)i << 56);
        sigact(14, on_alrm_fpu);
        t0 = now_ns();
        SC(SYS_alarm, 1);
        u32 mo = spin_with_fpu(20000000000UL);
        el = now_ns() - t0;
        int same = 1;
        for (int i = 0; i < 32; i++) if (xout[i] != xin[i]) same = 0;
        result("signal: SIGALRM interrupts a loop without syscalls", spin_hit == 14 && el > 500000000 && el < 4000000000L, 0);
        result("signal: FPU/SSE state saved and restored around the handler",
               same && mo == 0x3F80 && h_mxcsr_in == 0x1F80 && uc_fp_ok && uc_mxcsr == 0x3F80 && uc_xmm0 == xin[0], 0);
        /* AVX：フレームの fpstate は XSAVE の形（UC_FP_XSTATE、magic1・magic2、YMM の上位）で、ハンドラが壊した YMM は
           戻った後に元どおり。AVX のない CPU ではとばす */
        if (have_avx()) {
            for (int i = 0; i < 64; i++) yin[i] = 0x9e3779b97f4a7c15UL * (u64)(i + 3) ^ ((u64)i << 48);
            sigact(14, on_alrm_avx);
            SC(SYS_alarm, 1);
            spin_with_avx(20000000000UL);
            int ysame = 1;
            for (int i = 0; i < 64; i++) if (yout[i] != yin[i]) ysame = 0;
            result("signal: AVX (YMM) state saved in the XSAVE-format frame and restored around the handler",
                   y_hit == 14 && ysame && y_xstate && (y_flags & 1) && (y_bv & 4) && y_hi0 == yin[2] && y_hi15 == yin[63], 0);
        } else {
            out("LINUX-TEST: signal: AVX not available on this CPU: XSAVE frame test skipped\n");
        }
        /* tgkill で、syscall をせずに回っている別のスレッドへ */
        sigact(10, on_usr_child);
        u8 *stk2 = (u8 *)SC(SYS_mmap, 0, 65536, 3, 0x22, -1, 0);
        static i32 ptid2, ctid2;
        ctid2 = 1;
        i64 ctid_ = clone_thread(spinner, 0, stk2 + 65536, &ptid2, &ctid2);
        for (int k = 0; k < 300 && !c_started; k++) { struct timespec ts = {0, 10000000}; SC(SYS_nanosleep, &ts, 0); }
        i64 tk = SC(SYS_tgkill, SC(SYS_getpid, 0), ctid_, 10);
        for (int k = 0; k < 400 && !c_hit; k++) { struct timespec ts = {0, 10000000}; SC(SYS_nanosleep, &ts, 0); }
        for (int k = 0; k < 400 && __atomic_load_n(&ctid2, __ATOMIC_ACQUIRE) != 0; k++) { struct timespec ts = {0, 10000000}; SC(SYS_nanosleep, &ts, 0); }
        result("signal: tgkill reaches a thread looping without syscalls", ctid_ > 0 && tk == 0 && c_hit == 10 && c_hit_tid == ctid_ && ctid2 == 0, 0);
    }

    /* ---- パイプ・eventfd・socketpair・poll・select ---- */
    {
        i32 pf2[2];
        i64 pp = SC(SYS_pipe2, pf2, 0x800 /* O_NONBLOCK */);
        char pb2[8];
        i64 e0 = SC(SYS_read, pf2[0], pb2, 8);
        i64 w0 = SC(SYS_write, pf2[1], "abc", 3);
        struct pollfd q = {pf2[0], 1, 0};
        i64 pl = SC(SYS_poll, &q, 1, 0);
        u64 rset = 1UL << pf2[0];
        struct timespec zero = {0, 0};
        i64 sl = SC(SYS_select, pf2[0] + 1, &rset, 0, 0, &zero);
        i64 r0 = SC(SYS_read, pf2[0], pb2, 8);
        SC(SYS_close, pf2[1]);
        i64 eof = SC(SYS_read, pf2[0], pb2, 8);
        SC(SYS_close, pf2[0]);
        result("pipe2+poll+select (EAGAIN, data, EOF)", pp == 0 && e0 == -EAGAIN && w0 == 3 && pl == 1 && (q.revents & 1) && sl == 1 && (rset >> pf2[0] & 1) && r0 == 3 && contains(pb2, 3, "abc") && eof == 0, 0);
        i64 ev = SC(SYS_eventfd2, 5, 0);
        u64 v = 0, three = 3;
        i64 er1 = SC(SYS_read, ev, &v, 8);
        u64 v1 = v;
        SC(SYS_write, ev, &three, 8);
        i64 er2 = SC(SYS_read, ev, &v, 8);
        SC(SYS_close, ev);
        i32 sp[2];
        i64 spr = SC(SYS_socketpair, 1 /* AF_UNIX */, 1, 0, sp);
        SC(SYS_write, sp[0], "to-b", 4);
        SC(SYS_write, sp[1], "to-a", 4);
        char sa1[8], sb1[8];
        i64 rb = SC(SYS_read, sp[1], sb1, 8), ra = SC(SYS_read, sp[0], sa1, 8);
        SC(SYS_close, sp[0]); SC(SYS_close, sp[1]);
        result("eventfd+socketpair", ev >= 0 && er1 == 8 && v1 == 5 && er2 == 8 && v == 3 && spr == 0 && rb == 4 && contains(sb1, 4, "to-b") && ra == 4 && contains(sa1, 4, "to-a"), 0);
    }

    /* ---- statx・chdir・getcwd と、いくつかの問い合わせ ---- */
    {
        u8 sx[256];
        i64 sxr = SC(SYS_statx, AT_FDCWD, "/srv/www/index.html", 0, 0x7ff, sx);
        i64 sxsize = *(i64 *)(sx + 40);
        i64 cd = SC(SYS_chdir, "/srv/www");
        char cw[64]; memset_(cw, 0, sizeof cw);
        i64 gc = SC(SYS_getcwd, cw, sizeof cw);
        i64 rel = SC(SYS_openat, AT_FDCWD, "index.html", 0);
        if (rel >= 0) SC(SYS_close, rel);
        SC(SYS_chdir, "/");
        u32 ru[3] = {9, 9, 9};
        i64 gr = SC(SYS_getresuid, &ru[0], &ru[1], &ru[2]);
        u8 si[112];
        i64 sy = SC(SYS_sysinfo, si);
        i64 um = SC(SYS_umask, 022);
        result("statx+chdir+getcwd+getresuid+sysinfo+umask", sxr == 0 && sxsize == st.size && cd == 0 && gc > 0 && streq(cw, "/srv/www") && rel >= 0
               && gr == 0 && sy == 0 && um >= 0, 0);
    }

    /* 対象外の syscall：ENOSYS（Kura では監査ログにも記録される） */
    result("unknown syscall", SC(999, 0) == -ENOSYS, 0);

    /* ---- fork・wait4・kill・execve・vfork（FR-25） ---- */
    {
        /* fork：子は自分の写しのメモリを書き換え（親には見えない）、パイプで pid と親の pid を送って 7 で終わる */
        static volatile int var = 1;
        i32 pf[2];
        SC(SYS_pipe2, pf, 0);
        i64 pid = SC(SYS_fork, 0);
        if (pid == 0) {
            var = 2;
            SC(SYS_close, pf[0]);
            i64 v[3] = {SC(SYS_getpid, 0), SC(SYS_getppid, 0), var};
            SC(SYS_write, pf[1], v, sizeof v);
            SC(SYS_exit_group, 7);
        }
        SC(SYS_close, pf[1]);
        i64 got[3] = {0, 0, 0};
        u64 have = 0;
        while (have < sizeof got) { i64 r1 = SC(SYS_read, pf[0], (char *)got + have, sizeof got - have); if (r1 <= 0) break; have += r1; }
        i32 status = -1;
        i64 w = SC(SYS_wait4, pid, &status, 0, 0);
        i64 eof = SC(SYS_read, pf[0], got, 1);
        SC(SYS_close, pf[0]);
        result("fork+wait4+pipe", pid > 0 && w == pid && status == (7 << 8) && have == sizeof got && got[0] == pid && got[1] == SC(SYS_getpid, 0)
               && got[2] == 2 && var == 1 && eof == 0, 0);
        result("wait4 without children", SC(SYS_wait4, -1, &status, 1 /* WNOHANG */, 0) == -10 /* ECHILD */, 0);

        /* 書込み時の複製（COW）：fork の後、親と子がそれぞれ書いたページは相手に見えない。子はアプリの命令で書き（ページフォールト）、
           read で互換レイヤにも書かせる。Kura では互換レイヤの数（独自の syscall 0x4B55、Linux では ENOSYS）で、fork が 1 MiB
           （256 ページ）を写さずに共有し、書いたページだけを写したことも確かめる */
        {
            const u64 TAG = 0xC0C0000000000000UL;
            u64 *cb = (u64 *)SC(SYS_mmap, 0, 1 << 20, 3, 0x22, -1, 0);
            for (u64 i = 0; i < (1 << 17); i++) cb[i] = TAG | i;
            u64 m0[4] = {0, 0, 0, 0}, m1[4] = {0, 0, 0, 0};
            i64 ms = SC(0x4B55, m0);
            i32 a2[2], b2[2];
            SC(SYS_pipe2, a2, 0);
            SC(SYS_pipe2, b2, 0);
            i64 cp = SC(SYS_fork, 0);
            if (cp == 0) {
                int ok = 1;
                for (u64 i = 0; i < (1 << 17); i += 512) if (cb[i] != (TAG | i)) ok = 0;
                cb[0] = 1;
                char go = 0;
                SC(SYS_read, a2[0], &go, 1);
                if (SC(SYS_read, a2[0], (char *)&cb[512], 8) != 8) ok = 0;
                if (go != 'g' || cb[0] != 1 || cb[1] != (TAG | 1) || cb[512] != 0x1122334455667788UL || cb[513] != (TAG | 513) || cb[1024] != (TAG | 1024)) ok = 0;
                SC(SYS_write, b2[1], &ok, sizeof ok);
                SC(SYS_exit_group, ok ? 0 : 1);
            }
            cb[1024] = 2;
            char go = 'g';
            SC(SYS_write, a2[1], &go, 1);
            u64 val = 0x1122334455667788UL;
            SC(SYS_write, a2[1], &val, 8);
            int cok = 0;
            SC(SYS_read, b2[0], &cok, sizeof cok);
            i32 st4 = -1;
            i64 w5 = SC(SYS_wait4, cp, &st4, 0, 0);
            i64 ms2 = SC(0x4B55, m1);
            int pok = cb[0] == TAG && cb[512] == (TAG | 512) && cb[1024] == 2 && cb[1025] == (TAG | 1025);
            int stats = ms == -ENOSYS || (ms == 0 && ms2 == 0 && m1[0] - m0[0] >= 256 && m1[1] - m0[1] >= 3);
            if (ms == 0) {
                out("LINUX-TEST: info: fork shared "); outn((i64)(m1[0] - m0[0])); out(" pages, "); outn((i64)(m1[1] - m0[1]));
                out(" copied on write\n");
            }
            result("fork copy-on-write (parent and child writes, read() into a shared page)", cp > 0 && w5 == cp && st4 == 0 && cok && pok && stats, 0);
            SC(SYS_close, a2[0]); SC(SYS_close, a2[1]); SC(SYS_close, b2[0]); SC(SYS_close, b2[1]);
            SC(SYS_munmap, cb, 1 << 20);
        }

        /* 別のプロセスへの kill：pause で待つ子を SIGTERM で終わらせる（wait4 の状態はシグナル番号） */
        i64 k1 = SC(SYS_fork, 0);
        if (k1 == 0) { for (;;) SC(SYS_pause, 0); }
        struct timespec ms = {0, 20000000};
        SC(SYS_nanosleep, &ms, 0);
        i64 kr = SC(SYS_kill, k1, 15);
        status = -1;
        i64 w2 = SC(SYS_wait4, -1, &status, 0, 0);
        result("kill another process+wait4 (signaled)", k1 > 0 && kr == 0 && w2 == k1 && status == 15, 0);
    }

    /* ---- 資源の上限と、プロセスをまたぐ共有（FR-25） ---- */
    {
        /* 記述子：RLIMIT_NOFILE は 256 以上。パイプの書く側を 150 個複製し（番号は 64 を超える）、最後の複製から書いて読む側で読む */
        u64 rl[2] = {0, 0};
        i64 gl = SC(SYS_getrlimit, 7 /* RLIMIT_NOFILE */, rl);
        i32 pf[2];
        SC(SYS_pipe2, pf, 0);
        i64 dups[150];
        int nd = 0;
        for (; nd < 150; nd++) { dups[nd] = SC(SYS_dup, pf[1]); if (dups[nd] < 0) break; }
        i64 top = nd > 0 ? dups[nd - 1] : -1;
        i64 wr = top >= 0 ? SC(SYS_write, top, "hi", 2) : -1;
        struct pollfd q = {(i32)top, 4 /* POLLOUT */, 0};
        i64 pl = SC(SYS_poll, &q, 1, 0);
        char b[4];
        i64 rd = SC(SYS_read, pf[0], b, 4);
        for (int i = 0; i < nd; i++) SC(SYS_close, dups[i]);
        SC(SYS_close, pf[1]);
        i64 eof = SC(SYS_read, pf[0], b, 4);
        SC(SYS_close, pf[0]);
        result("more than 64 descriptors (dup, write, poll, EOF after closing all)", gl == 0 && rl[0] >= 256 && nd == 150 && top > 64 && wr == 2 && pl == 1
               && rd == 2 && contains(b, 2, "hi") && eof == 0, 0);

        /* プロセス：12 個の子を同時に生かし（親と合わせて 8 を超える）、パイプが閉じるまで待たせてから終わらせる */
        i32 gate[2];
        SC(SYS_pipe2, gate, 0);
        i64 kids[12];
        int nk = 0;
        for (; nk < 12; nk++) {
            i64 c = SC(SYS_fork, 0);
            if (c == 0) {
                SC(SYS_close, gate[1]);
                char x;
                SC(SYS_read, gate[0], &x, 1);
                SC(SYS_exit_group, 20 + nk);
            }
            if (c < 0) break;
            kids[nk] = c;
        }
        SC(SYS_close, gate[1]);
        int okk = 1;
        for (int i = 0; i < nk; i++) {
            i32 st5 = -1;
            i64 w5 = SC(SYS_wait4, kids[i], &st5, 0, 0);
            if (w5 != kids[i] || st5 != ((20 + i) << 8)) okk = 0;
        }
        SC(SYS_close, gate[0]);
        result("12 child processes alive at once", nk == 12 && okk, 0);

        /* SCM_RIGHTS：送った後に送り手が閉じた eventfd も、受け手が受け取るまで生きている（次の eventfd に使い回されない） */
        i32 sp[2];
        SC(SYS_socketpair, 1 /* AF_UNIX */, 1, 0, sp);
        i64 ev = SC(SYS_eventfd2, 7, 0);
        u64 ctl[3] = {20, 1 | (1UL << 32) /* SOL_SOCKET, SCM_RIGHTS */, (u64)(u32)ev};
        char one = 'x';
        u64 iov[2] = {(u64)&one, 1};
        u64 msg[7] = {0, 0, (u64)iov, 1, (u64)ctl, 24, 0};
        i64 sm = SC(SYS_sendmsg, sp[0], msg, 0);
        SC(SYS_close, ev);
        i64 ev2 = SC(SYS_eventfd2, 9, 0);
        u64 rctl[4] = {0, 0, 0, 0};
        char got1 = 0;
        u64 riov[2] = {(u64)&got1, 1};
        u64 rmsg[7] = {0, 0, (u64)riov, 1, (u64)rctl, sizeof rctl, 0};
        i64 rm = SC(SYS_recvmsg, sp[1], rmsg, 0);
        i64 nfd = rm == 1 && rctl[0] == 20 ? (i64)(u32)rctl[2] : -1;
        u64 v = 0, v2 = 0;
        i64 r1 = nfd >= 0 ? SC(SYS_read, nfd, &v, 8) : -1;
        i64 r2 = SC(SYS_read, ev2, &v2, 8);
        if (nfd >= 0) SC(SYS_close, nfd);
        SC(SYS_close, ev2); SC(SYS_close, sp[0]); SC(SYS_close, sp[1]);
        result("SCM_RIGHTS keeps a descriptor the sender closed in flight", sm == 1 && rm == 1 && got1 == 'x' && nfd >= 0 && r1 == 8 && v == 7 && r2 == 8 && v2 == 9, 0);
    }
    if (on_kura) {
        /* execve：fork した子で、動的リンクのプログラム（musl・glibc。動的リンカと libc.so は /lib・/lib64）を起動する。
         * 引数と環境変数を渡し、終了コード（引数の数）を wait4 で受け取る */
        static const char *progs[2] = {"/bin/dyn-musl", "/bin/dyn-glibc"};
        static const char *codes[2] = {"5", "6"};
        for (int i = 0; i < 2; i++) {
            const char *argv[3] = {progs[i], codes[i], 0};
            const char *envp[3] = {"KURA_EXEC=yes", "PATH=/bin", 0};
            i64 c = SC(SYS_fork, 0);
            if (c == 0) {
                SC(SYS_execve, progs[i], argv, envp);
                SC(SYS_exit_group, 100);
            }
            i32 st2 = -1;
            i64 w3 = SC(SYS_wait4, c, &st2, 0, 0);
            result(i == 0 ? "fork+execve (musl, dynamically linked)" : "fork+execve (glibc, dynamically linked)", c > 0 && w3 == c && st2 == ((5 + i) << 8), 0);
        }
        /* vfork：子が execve するまで親は止まる。子は親のメモリを写して動く */
        const char *argv2[3] = {"/bin/dyn-musl", "9", 0};
        const char *envp2[2] = {"KURA_EXEC=yes", 0};
        i64 vc = SC(SYS_vfork, 0);
        if (vc == 0) {
            SC(SYS_execve, "/bin/dyn-musl", argv2, envp2);
            SC(SYS_exit_group, 100);
        }
        i32 st3 = -1;
        i64 w4 = SC(SYS_wait4, vc, &st3, 0, 0);
        result("vfork+execve", vc > 0 && w4 == vc && st3 == (9 << 8), 0);
        /* 共有ライブラリ：動的リンカ・libc.so（署名済み initrd の /lib・/lib64）のページは、2 つ目以降のプロセスでは写さずに共有する */
        u64 m2[4] = {0, 0, 0, 0};
        i64 ms3 = SC(0x4B55, m2);
        out("LINUX-TEST: info: "); outn((i64)m2[2]); out(" pages of signed initrd files mapped shared, "); outn((i64)m2[3]); out(" of them from the page cache\n");
        result("shared library pages shared between processes", ms3 == 0 && m2[2] > 0 && m2[3] > 0, 0);
        /* execve の失敗はプログラムを変えずに戻る：ないファイル・ELF でないファイル */
        i64 e1 = SC(SYS_execve, "/bin/none", argv2, envp2);
        i64 e2 = SC(SYS_execve, "/srv/www/index.html", argv2, envp2);
        result("execve errors (ENOENT, ENOEXEC)", e1 == -ENOENT && e2 == -8, 0);
    }

    {
        /* NUMA：sched_setaffinity で別のノードのコアへ移ると、プロセスのページもそのノードへ移る（Kura の互換レイヤ）。
         * ページのノードは move_pages（nodes = NULL）で、コアとノードは getcpu で確かめる。move_pages で 1 ページを元のノードへ移し、
         * 最後に元のコアへ戻す（ページも戻る）。ノードが 1 つなら、ページが元のノードのまま中身も変わらないことだけを確かめる */
        enum { NPG = 16 };
        u32 cpu0 = 999, node0 = 999;
        i64 g0 = SC(SYS_getcpu, &cpu0, &node0, 0);
        u64 mask0[16];
        memset_(mask0, 0, sizeof mask0);
        i64 ga = SC(SYS_sched_getaffinity, 0, sizeof mask0, mask0);
        u8 *buf = (u8 *)SC(SYS_mmap, 0, NPG * 4096, 3, 0x22, -1, 0);
        void *pages[NPG];
        i32 stv[NPG], nodes[NPG];
        for (int i = 0; i < NPG; i++) { buf[i * 4096] = (u8)(i + 1); buf[i * 4096 + 4095] = (u8)(0xA0 + i); pages[i] = buf + i * 4096; }
        int same = 1, intact = 1;
        i64 q0 = SC(SYS_move_pages, 0, NPG, pages, 0, stv, 0);
        for (int i = 0; i < NPG; i++) if (stv[i] != (i32)node0) same = 0;
        /* 別のノードのコアを探す（許されたコアを順に試す） */
        i64 other = -1;
        u32 ocpu = 0, onode = 0;
        for (int c = 0; c < 64 && other < 0; c++) {
            if (!((mask0[0] >> c) & 1)) continue;
            u64 m = 1ul << c;
            if (SC(SYS_sched_setaffinity, 0, 8, &m) != 0) continue;
            u32 cc = 999, nn = 999;
            SC(SYS_getcpu, &cc, &nn, 0);
            if (nn != node0) { other = c; ocpu = cc; onode = nn; }
        }
        if (other < 0) {
            u64 m1 = 1ul << cpu0;
            SC(SYS_sched_setaffinity, 0, 8, &m1);
            SC(SYS_sched_setaffinity, 0, sizeof mask0, mask0);
            i64 q1 = SC(SYS_move_pages, 0, NPG, pages, 0, stv, 0);
            for (int i = 0; i < NPG; i++) {
                if (stv[i] != (i32)node0) same = 0;
                if (buf[i * 4096] != (u8)(i + 1) || buf[i * 4096 + 4095] != (u8)(0xA0 + i)) intact = 0;
            }
            out("LINUX-TEST: info: NUMA: one node (cpu "); outn(cpu0); out(", node "); outn(node0); out(")\n");
            result("NUMA: getcpu, sched_setaffinity and move_pages on one node", g0 == 0 && ga > 0 && q0 == 0 && q1 == 0 && same && intact, 0);
        } else {
            int moved = 1, back1 = 0, back = 1;
            i64 q1 = SC(SYS_move_pages, 0, NPG, pages, 0, stv, 0);
            for (int i = 0; i < NPG; i++) {
                if (stv[i] != (i32)onode) moved = 0;
                if (buf[i * 4096] != (u8)(i + 1) || buf[i * 4096 + 4095] != (u8)(0xA0 + i)) intact = 0;
            }
            /* 書いても新しいノードのページのまま */
            for (int i = 0; i < NPG; i++) buf[i * 4096 + 1] = (u8)(0x50 + i);
            /* move_pages で 1 ページ目だけを元のノードへ */
            nodes[0] = (i32)node0;
            i64 q2 = SC(SYS_move_pages, 0, 1, pages, nodes, stv, 0);
            i32 s2 = stv[0];
            i64 q3 = SC(SYS_move_pages, 0, NPG, pages, 0, stv, 0);
            back1 = q2 == 0 && s2 == (i32)node0 && stv[0] == (i32)node0 && stv[1] == (i32)onode;
            /* 元のコアへ戻る：ページも元のノードへ。その後で最初のマスクに戻す（今のコアがマスクにあるので動かない） */
            u64 m1 = 1ul << cpu0;
            i64 rb = SC(SYS_sched_setaffinity, 0, 8, &m1);
            rb |= SC(SYS_sched_setaffinity, 0, sizeof mask0, mask0);
            u32 cc = 999, nn = 999;
            SC(SYS_getcpu, &cc, &nn, 0);
            i64 q4 = SC(SYS_move_pages, 0, NPG, pages, 0, stv, 0);
            for (int i = 0; i < NPG; i++) {
                if (stv[i] != (i32)node0) back = 0;
                if (buf[i * 4096] != (u8)(i + 1) || buf[i * 4096 + 1] != (u8)(0x50 + i) || buf[i * 4096 + 4095] != (u8)(0xA0 + i)) intact = 0;
            }
            out("LINUX-TEST: info: NUMA: cpu "); outn(cpu0); out(" (node "); outn(node0); out(") -> cpu "); outn(ocpu); out(" (node "); outn(onode);
            out("): "); outn(NPG); out(" pages on node "); outn(onode); out(moved ? " after the move" : " NOT moved"); out(", back on cpu "); outn(cc);
            out(" (node "); outn(nn); out(")\n");
            result("NUMA: pages follow the process to a core on another node and back (sched_setaffinity, getcpu, move_pages)",
                   g0 == 0 && ga > 0 && q0 == 0 && same && q1 == 0 && moved && intact && back1 && q3 == 0 && rb == 0 && cc == cpu0 && nn == node0 && q4 == 0 && back, 0);
        }
        SC(SYS_munmap, buf, NPG * 4096);
    }

    out("LINUX-TEST: done, "); outn(fails); out(" failure(s)\n");
    SC(SYS_exit_group, fails ? 1 : 0);
    for (;;) {}
}

__asm__(".globl _start\n_start:\n xorq %rbp, %rbp\n andq $-16, %rsp\n callq _start_c\n hlt\n");

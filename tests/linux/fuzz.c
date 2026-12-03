/* Kura の Linux 互換レイヤのファジング（NR-03）。libc を使わない静的な x86-64 Linux 実行ファイル。
 * tools/kura.py test-fuzz で hello-linux の代わりに動き、互換レイヤが扱う syscall を乱数の引数（正しい・壊れたポインタ、
 * 記述子、フラグ、長さ）で 20,000 回呼ぶ。互換レイヤが落ちずに答え続ければ "LFUZZ: done" を出して 0 で終わる。
 * 自分を終わらせるだけの syscall（exit・clone・シグナルの設定・自分のコードの unmap など）は呼ばない。
 * ずっと待つ syscall は 50 ms ごとの SIGALRM（setitimer）で EINTR になる。
 * ホストの Linux では動かさない（乱数のパスで unlink・rename などを呼ぶため）。
 */
typedef unsigned long u64;
typedef long i64;
typedef unsigned int u32;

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

static void out(int fd, const char *s) { u64 n = 0; while (s[n]) n++; SC(1, fd, s, n); }
static void outn(int fd, i64 v) {
    char b[24]; int i = 23; int neg = v < 0; u64 x = neg ? -v : v; b[i] = 0;
    do { b[--i] = '0' + x % 10; x /= 10; } while (x);
    if (neg) b[--i] = '-';
    out(fd, b + i);
}

void restore_rt(void);
__asm__(".globl restore_rt\nrestore_rt:\n movq $15, %rax\n syscall\n");
static void on_alrm(int s) { (void)s; }

static u64 seed = 0x9E3779B97F4A7C15UL;
static u64 rnd(void) { seed ^= seed << 13; seed ^= seed >> 7; seed ^= seed << 17; return seed; }

/* 呼んでよい syscall（互換レイヤが扱うもの。exit・clone・rt_sigreturn・rt_sigaction・rt_sigprocmask・rt_sigsuspend・
 * alarm・setitimer・kill 系・mprotect・munmap・mremap は除く） */
static const short calls[] = {
    0, 1, 2, 3, 4, 5, 6, 7, 8, 9, 12, 16, 17, 18, 19, 20, 21, 22, 23, 24, 26, 28, 32, 33, 34, 35, 36, 39, 40, 41, 42, 43, 44, 45,
    46, 47, 48, 49, 50, 51, 52, 53, 54, 55, 61, 63, 72, 73, 74, 75, 76, 77, 79, 80, 82, 83, 84, 85, 86, 87, 88, 89, 90, 91, 92,
    95, 96, 97, 98, 99, 100, 102, 104, 105, 107, 108, 110, 111, 115, 118, 120, 121, 124, 127, 131, 137, 138, 157, 158, 160,
    186, 201, 202, 203, 204, 213, 217, 218, 221, 228, 229, 230, 232, 233, 257, 258, 262, 263, 264, 267, 269, 270, 271, 273,
    280, 281, 284, 288, 290, 291, 292, 293, 295, 296, 302, 309, 316, 318, 332, 425, 426, 427, 439, 999, 57, 59, 101,
};

static char *scratch;

static i64 arg(void) {
    switch (rnd() % 14) {
    case 0: return 0;
    case 1: return 1;
    case 2: return (i64)(rnd() % 24);                          /* 記述子らしい値 */
    case 3: return -1;
    case 4: return (i64)(scratch + rnd() % 65536);             /* 書ける領域 */
    case 5: return (i64)(scratch + 65536 - rnd() % 64);        /* 端 */
    case 6: return 0xdead0000;                                 /* マップされていない */
    case 7: return (i64)0xffff800000000000UL;                  /* カーネル */
    case 8: return (i64)(rnd() % 4096);
    case 9: return (i64)(rnd() & 0xfff7fff);                   /* フラグらしい値（MAP_FIXED などは混ざりうるが下で消す） */
    case 10: return (i64)scratch;
    case 11: return -100;                                      /* AT_FDCWD */
    case 12: return (i64)(rnd() % 100000000);
    default: return (i64)rnd();
    }
}

void _start_c(void) {
    /* 結果は fd 60 に出す（0〜20 は乱数の記述子が当たるので、出力を混ぜないように閉じる） */
    SC(33, 1, 60);
    SC(3, 0); SC(3, 1); SC(3, 2);
    scratch = (char *)SC(9, 0, 65536 + 4096, 3, 0x22, -1, 0);
    for (int i = 0; i < 65536; i++) scratch[i] = (char)rnd();
    /* パスらしい文字列も置いておく */
    const char *paths[] = {"/srv/www/index.html", "/data/fz", "/data/fz/a", "/data", "/", "x"};
    for (int p = 0; p < 6; p++) { char *d = scratch + 1024 * (p + 1); const char *s = paths[p]; while ((*d++ = *s++)) {} }
    /* SIGALRM：50 ms ごと（待ち続ける syscall を EINTR にする） */
    struct { void *h; u64 flags; void (*r)(void); u64 mask; } sa = {(void *)on_alrm, 0x04000000, restore_rt, 0};
    SC(13, 14, &sa, 0, 8);
    struct { i64 is, iu, vs, vu; } it = {0, 50000, 0, 50000};
    SC(38, 0, &it, 0);
    /* 実際の記述子もいくつか作っておく */
    SC(257, -100, "/srv/www/index.html", 0);
    SC(41, 2, 2, 0);
    SC(41, 2, 1, 0);
    SC(291, 0);
    SC(290, 0, 0);
    i64 errors = 0, n = 0;
    for (; n < 20000; n++) {
        i64 nr = calls[rnd() % (sizeof calls / sizeof calls[0])];
        i64 a0 = arg(), a1 = arg(), a2 = arg(), a3 = arg(), a4 = arg(), a5 = arg();
        /* mmap は MAP_FIXED（0x10）を使わない（自分のコードを壊さない）。fd 60 には書かない */
        if (nr == 9) { a3 &= ~0x10L; a0 = 0; }
        if (a0 == 60) a0 = 61;
        i64 r = SC(nr, a0, a1, a2, a3, a4, a5);
        if (r < 0) errors++;
    }
    out(60, "LFUZZ: done ");
    outn(60, n);
    out(60, " random syscalls (");
    outn(60, errors);
    out(60, " returned an error)\n");
    SC(231, 0);
    for (;;) {}
}

__asm__(".globl _start\n_start:\n xorq %rbp, %rbp\n andq $-16, %rsp\n callq _start_c\n hlt\n");

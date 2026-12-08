/* Kura の Linux 互換レイヤの動的リンクの試験（FR-25）。
 * 普通の C のプログラムを musl と glibc で動的リンクし（PIE、PT_INTERP の動的リンカが libc.so を読み込む）、
 * hello-linux が fork・execve で起動する。libc の機能（stdio・malloc・文字列・環境変数・ファイル）を使い、
 * 結果を "LINUX-TEST: dyn-<libc> ok|FAIL" で出す。argv[1] の数を終了コードにする（親が wait4 で確かめる）。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include <fcntl.h>

#ifdef __GLIBC__
#define LIBC "glibc"
#else
#define LIBC "musl"
#endif

static int cmp(const void *a, const void *b) { return *(const int *)a - *(const int *)b; }

int main(int argc, char **argv) {
    int ok = 1;
    char why[128] = "";
    /* 引数と環境変数（execve で渡したもの） */
    const char *env = getenv("KURA_EXEC");
    if (argc != 2 || !env || strcmp(env, "yes") != 0) { ok = 0; snprintf(why, sizeof why, "argc=%d env=%s", argc, env ? env : "(none)"); }
    /* malloc（brk・mmap）と qsort（libc の中の関数ポインタ、再配置の済んだ PLT・GOT） */
    int n = 20000;
    int *v = malloc(n * sizeof(int));
    char *big = malloc(1 << 20);
    if (!v || !big) { ok = 0; strcpy(why, "malloc"); }
    else {
        for (int i = 0; i < n; i++) v[i] = (i * 7919) % n;
        qsort(v, n, sizeof(int), cmp);
        for (int i = 0; i < n; i++) if (v[i] != i) { ok = 0; strcpy(why, "qsort"); break; }
        memset(big, 0x5A, 1 << 20);
        if (big[(1 << 20) - 1] != 0x5A) { ok = 0; strcpy(why, "big"); }
        free(v);
        free(big);
    }
    /* stdio でファイルを読む（fopen・fgets） */
    FILE *f = fopen("/srv/www/index.html", "r");
    char line[256] = "";
    if (!f || !fgets(line, sizeof line, f) || !strstr(line, "html")) { ok = 0; strcpy(why, "fopen"); }
    if (f) fclose(f);
    /* 書式付き出力 */
    char buf[64];
    snprintf(buf, sizeof buf, "%d-%s-%.2f", 42, "x", 1.5);
    if (strcmp(buf, "42-x-1.50") != 0) { ok = 0; strcpy(why, "snprintf"); }
    printf("LINUX-TEST: dyn-%s %s pid %d, %s via %s %s\n", LIBC, ok ? "ok" : "FAIL", (int)getpid(), argv[0],
           LIBC, ok ? "(dynamically linked: interpreter + libc.so)" : why);
    fflush(stdout);
    return ok ? atoi(argc > 1 ? argv[1] : "0") : 99;
}

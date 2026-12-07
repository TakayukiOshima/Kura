/*
 * kfuzz の被験物：カーネル（kernel/tests/kfuzz.tsr の kfuzz_entry）。
 *
 * tools/covfuzz.py が `tsr test --release` の IR から作る：kfuzz_entry・KF_INPUT・KF_LEN を外から見える名前にし、
 * インラインアセンブリ（rdtsc は kf_rdtsc、他は特権命令なので 0 を返す関数）を置き換える。
 * 入力はそのまま KF_INPUT に写し、kfuzz_entry が 20 バイトずつ syscall にしてカーネルの syscall の入口へ渡す。
 * 不変条件が破れると Tsurugi の assert がパニックし（exit）、異常終了として保存される。
 */
#include <stdio.h>
#include <stdlib.h>
#include <string.h>
#include <unistd.h>
#include "kfuzz.h"

extern uint8_t kfuzz_input[16384];
extern uint64_t kfuzz_len;
void kura_kernel_fuzz_entry(void);

void target_init(ServerInfo *inf) { (void)inf; }
int target_setup_event(int step, Event *e) { (void)step; (void)e; return 0; }
int target_next_event(const uint8_t **p, const uint8_t *end, Event *e) { (void)p; (void)end; (void)e; return 0; }
void target_call(Regs *r) { (void)r; }

/* kfuzz.c の main が呼ぶ「サーバの入口」の代わり：ここで写しを取り、子は入力でカーネルを 1 回動かす */
void kura_server_start(uint64_t info) {
    (void)info;
    kf_fork_here();
    uint64_t n = (uint64_t)(kf_in_end - kf_in_p);
    if (n > sizeof kfuzz_input) n = sizeof kfuzz_input;
    memcpy(kfuzz_input, kf_in_p, n);
    kfuzz_len = n;
    kura_kernel_fuzz_entry();
    fflush(stdout);
    _exit(0);
}

/* カーネルの特権命令（cr3・cr4・MSR・invlpg・clflush・ポート I/O・%gs）の代わり：何もしない／0 を返す */
void kf_kasm(uint64_t a, ...) { (void)a; }
uint64_t kf_kasm_val(uint64_t a, ...) { (void)a; return 0; }

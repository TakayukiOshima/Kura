/* kfuzz の被験物ごとの部分（target_*.c）とファザの共通部分（kfuzz.c）の約束 */
#ifndef KFUZZ_H
#define KFUZZ_H
#include <stdint.h>
#include "kura_gen.h"

/* Kura の syscall のレジスタ（libos の sys.Regs と同じ並び） */
typedef struct { uint64_t rax, rdi, rsi, rdx, r8, r9, r10, r12, r13; } Regs;

/* サーバの Recv に返す 1 つの出来事 */
typedef struct {
    uint64_t timeout;      /* 0 でなければ「時間が経った」（ナノ秒）：期限つきの Recv に Timeout を返す */
    uint64_t badge, label, len;
    uint64_t mr[4];
    uint32_t nbytes;       /* IPC バッファ（+32）に置くバイト列 */
    uint8_t bytes[928];
} Event;

extern uint64_t kf_clock;
extern const uint8_t *kf_in_p, *kf_in_end;     /* 子の中の、まだ使っていない入力 */
void kf_fork_here(void);                        /* 起動の手順を待たずにここで写しを取る（入力で起動時の状態を変える被験物） */
void kf_map(uint64_t va, uint64_t len);
void kura_server_start(uint64_t info);          /* サーバの _start（名前を変えたもの） */
void kf_reboot(void);                           /* 機械の再起動：同じ写しから起動し直し、入力の続きを渡す（戻らない） */

/* 被験物が用意するもの */
void target_init(ServerInfo *inf);              /* 情報ページの残りと、使う固定の領域 */
int target_setup_event(int step, Event *e);     /* 起動の手順（写しを取る前）。なければ 0 */
int target_next_event(const uint8_t **p, const uint8_t *end, Event *e);   /* 入力から次の出来事。尽きたら 0 */
void target_call(Regs *r);                      /* サーバが出す Call（他のサーバへの要求）に答える */
/* なくてもよいもの */
void target_run_begin(void);                    /* 1 つの入力を動かす前に（親で）：再起動をまたぐ共有の状態を初めに戻す */
int target_syscall(Regs *r);                    /* syscall を被験物が扱うなら 1 */
void target_reply(Regs *r);                     /* サーバがクライアントへ返した返事（Reply・ReplyRecv） */
#endif

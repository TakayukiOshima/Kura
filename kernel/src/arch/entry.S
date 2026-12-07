/* Kura：x86-64 のカーネル入口（LR-03）。
 * すべての入口はユーザのレジスタを「現在のスレッドの TCB の先頭（context）」へ保存し、コアごとの
 * カーネルスタックで Tsurugi の処理を呼ぶ。戻るときは kura_prepare_return が選んだスレッドの context を復元する。
 * カーネルスタックはコアごとに1本（詳細設計書 3.4）。
 *
 * context（TCB の先頭、8 バイト単位）：
 *   0 rax 1 rbx 2 rcx 3 rdx 4 rsi 5 rdi 6 rbp 7 r8 8 r9 9 r10 10 r11 11 r12 12 r13 13 r14 14 r15
 *   15 rip 16 rflags 17 rsp 18 fs_base 19 gs_base 20 入口の種類（0=syscall、1=割込み・例外・新規）
 * GS ベース = CPU の入口の領域（KPTI）。+0 の入口のページはユーザの表にもある：0 ユーザの rsp の退避 8 ユーザの rax の退避。
 * +4096 の非公開の領域（カーネルの表だけ）：+0 自身 +8 カーネルスタックの先頭 +16 現在の TCB +24 退避用 +32 コア番号
 * +40 トランポリンのスタックの先頭。
 * KPTI：ユーザは VSpace のユーザ用の表（カーネル用 + 4 KiB）で動く。入口で CR3 のビット 12 を落としてカーネル用へ、
 * 出口で立ててユーザ用へ切り替える。切替えの前後で動くコードはすべて .text.kpti（ユーザの表にもある）に置く。
 * PCID（pcid.tsr）：ユーザ用の表の PCID はカーネル用の PCID | 0x800。入口ではビット 12 と 11 を落とし、入口のページの +16 の値
 * （PCID を使うコアではビット 63 = TLB を消さない、使わなければ 0）を足す。出口ではビット 12 と 11 を立て、+24 の値を足す
 * （ユーザ用の PCID の TLB を消すときは 0）。
 */
    .set G_URSP, 0
    .set G_URAX, 8
    .set G_KNOFLUSH, 16
    .set G_UNOFLUSH, 24
    .set G_KSTACK, 4104
    .set G_TCB, 4112
    .set G_SCRATCH, 4120
    .set G_TRAMP, 4136
    .set CTX_RIP, 120
    .set CTX_RFLAGS, 128
    .set CTX_RSP, 136
    .set CTX_KIND, 160
    .set USER_CS, 0x23
    .set USER_SS, 0x1b

    .section .text.entry, "ax"
    .globl _start
_start:
    /* ブートローダから：RDI = Handoff の仮想アドレス。ブート用スタックへ切り替える */
    leaq boot_stack_top(%rip), %rsp
    xorq %rbp, %rbp
    call kura_main
1:  cli
    hlt
    jmp 1b

    .section .text.kpti, "ax"
/* ---------------- syscall ---------------- */
    .globl kura_syscall_entry
kura_syscall_entry:
    endbr64
    swapgs
    movq %rsp, %gs:G_URSP
    movq %rax, %gs:G_URAX
    /* カーネル用の表へ（ユーザ用 = カーネル用 + 4 KiB） */
    movq %cr3, %rax
    andq $-6145, %rax
    orq %gs:G_KNOFLUSH, %rax
    movq %rax, %cr3
    movq %gs:G_URAX, %rax
    movq %gs:G_TCB, %rsp
    movq %rax, 0(%rsp)
    movq %rbx, 8(%rsp)
    movq %rcx, 16(%rsp)
    movq %rdx, 24(%rsp)
    movq %rsi, 32(%rsp)
    movq %rdi, 40(%rsp)
    movq %rbp, 48(%rsp)
    movq %r8, 56(%rsp)
    movq %r9, 64(%rsp)
    movq %r10, 72(%rsp)
    movq %r11, 80(%rsp)
    movq %r12, 88(%rsp)
    movq %r13, 96(%rsp)
    movq %r14, 104(%rsp)
    movq %r15, 112(%rsp)
    movq %rcx, CTX_RIP(%rsp)
    movq %r11, CTX_RFLAGS(%rsp)
    movq %gs:G_URSP, %rax
    movq %rax, CTX_RSP(%rsp)
    movq $0, CTX_KIND(%rsp)
    movq %gs:G_KSTACK, %rsp
    xorq %rbp, %rbp
    call kura_syscall
    jmp kura_return_to_user

/* ---------------- 割込み・例外 ---------------- */
/* 入口には endbr64 を置く（カーネルの IBT、SR-05：割込み・例外・syscall で入った直後は endbr64 が要る） */
.macro ISR_NOERR n
isr\n:
    endbr64
    pushq $0
    pushq $\n
    jmp isr_common
.endm
.macro ISR_ERR n
isr\n:
    endbr64
    pushq $\n
    jmp isr_common
.endm

    ISR_NOERR 0
    ISR_NOERR 1
    ISR_NOERR 2
    ISR_NOERR 3
    ISR_NOERR 4
    ISR_NOERR 5
    ISR_NOERR 6
    ISR_NOERR 7
    ISR_ERR 8
    ISR_NOERR 9
    ISR_ERR 10
    ISR_ERR 11
    ISR_ERR 12
    ISR_ERR 13
    ISR_ERR 14
    ISR_NOERR 15
    ISR_NOERR 16
    ISR_ERR 17
    ISR_NOERR 18
    ISR_NOERR 19
    ISR_NOERR 20
    ISR_ERR 21
    ISR_NOERR 22
    ISR_NOERR 23
    ISR_NOERR 24
    ISR_NOERR 25
    ISR_NOERR 26
    ISR_NOERR 27
    ISR_NOERR 28
    ISR_ERR 29
    ISR_ERR 30
    ISR_NOERR 31
    ISR_NOERR 32
    ISR_NOERR 33
    ISR_NOERR 34
    ISR_NOERR 35
    ISR_NOERR 36
    ISR_NOERR 37
    ISR_NOERR 38
    ISR_NOERR 39
    ISR_NOERR 40
    ISR_NOERR 41
    ISR_NOERR 42
    ISR_NOERR 43
    ISR_NOERR 44
    ISR_NOERR 45
    ISR_NOERR 46
    ISR_NOERR 47
    ISR_NOERR 48
    ISR_NOERR 49
    ISR_NOERR 50
    ISR_NOERR 51
    ISR_NOERR 52
    ISR_NOERR 53
    ISR_NOERR 54
    ISR_NOERR 55
    ISR_NOERR 56
    ISR_NOERR 57
    ISR_NOERR 58
    ISR_NOERR 59
    ISR_NOERR 60
    ISR_NOERR 61
    ISR_NOERR 62
    ISR_NOERR 63
    ISR_NOERR 64
    ISR_NOERR 65
    ISR_NOERR 66
    ISR_NOERR 67
    ISR_NOERR 68
    ISR_NOERR 69
    ISR_NOERR 70
    ISR_NOERR 71
    ISR_NOERR 72
    ISR_NOERR 73
    ISR_NOERR 74
    ISR_NOERR 75
    ISR_NOERR 76
    ISR_NOERR 77
    ISR_NOERR 78
    ISR_NOERR 79
    ISR_NOERR 80
    ISR_NOERR 81
    ISR_NOERR 82
    ISR_NOERR 83
    ISR_NOERR 84
    ISR_NOERR 85
    ISR_NOERR 86
    ISR_NOERR 87
    ISR_NOERR 88
    ISR_NOERR 89
    ISR_NOERR 90
    ISR_NOERR 91
    ISR_NOERR 92
    ISR_NOERR 93
    ISR_NOERR 94
    ISR_NOERR 95
    ISR_NOERR 96
    ISR_NOERR 97
    ISR_NOERR 98
    ISR_NOERR 99
    ISR_NOERR 100
    ISR_NOERR 101
    ISR_NOERR 102
    ISR_NOERR 103
    ISR_NOERR 104
    ISR_NOERR 105
    ISR_NOERR 106
    ISR_NOERR 107
    ISR_NOERR 108
    ISR_NOERR 109
    ISR_NOERR 110
    ISR_NOERR 111
    ISR_NOERR 112
    ISR_NOERR 113
    ISR_NOERR 114
    ISR_NOERR 115
    ISR_NOERR 116
    ISR_NOERR 117
    ISR_NOERR 118
    ISR_NOERR 119
    ISR_NOERR 120
    ISR_NOERR 121
    ISR_NOERR 122
    ISR_NOERR 123
    ISR_NOERR 124
    ISR_NOERR 125
    ISR_NOERR 126
    ISR_NOERR 127
    ISR_NOERR 128
    ISR_NOERR 129
    ISR_NOERR 130
    ISR_NOERR 131
    ISR_NOERR 132
    ISR_NOERR 133
    ISR_NOERR 134
    ISR_NOERR 135
    ISR_NOERR 136
    ISR_NOERR 137
    ISR_NOERR 138
    ISR_NOERR 139
    ISR_NOERR 140
    ISR_NOERR 141
    ISR_NOERR 142
    ISR_NOERR 143
    ISR_NOERR 144
    ISR_NOERR 145
    ISR_NOERR 146
    ISR_NOERR 147
    ISR_NOERR 148
    ISR_NOERR 149
    ISR_NOERR 150
    ISR_NOERR 151
    ISR_NOERR 152
    ISR_NOERR 153
    ISR_NOERR 154
    ISR_NOERR 155
    ISR_NOERR 156
    ISR_NOERR 157
    ISR_NOERR 158
    ISR_NOERR 159
    ISR_NOERR 160
    ISR_NOERR 161
    ISR_NOERR 162
    ISR_NOERR 163
    ISR_NOERR 164
    ISR_NOERR 165
    ISR_NOERR 166
    ISR_NOERR 167
    ISR_NOERR 168
    ISR_NOERR 169
    ISR_NOERR 170
    ISR_NOERR 171
    ISR_NOERR 172
    ISR_NOERR 173
    ISR_NOERR 174
    ISR_NOERR 175
    ISR_NOERR 176
    ISR_NOERR 177
    ISR_NOERR 178
    ISR_NOERR 179
    ISR_NOERR 180
    ISR_NOERR 181
    ISR_NOERR 182
    ISR_NOERR 183
    ISR_NOERR 184
    ISR_NOERR 185
    ISR_NOERR 186
    ISR_NOERR 187
    ISR_NOERR 188
    ISR_NOERR 189
    ISR_NOERR 190
    ISR_NOERR 191
    ISR_NOERR 192
    ISR_NOERR 193
    ISR_NOERR 194
    ISR_NOERR 195
    ISR_NOERR 196
    ISR_NOERR 197
    ISR_NOERR 198
    ISR_NOERR 199
    ISR_NOERR 200
    ISR_NOERR 201
    ISR_NOERR 202
    ISR_NOERR 203
    ISR_NOERR 204
    ISR_NOERR 205
    ISR_NOERR 206
    ISR_NOERR 207
    ISR_NOERR 208
    ISR_NOERR 209
    ISR_NOERR 210
    ISR_NOERR 211
    ISR_NOERR 212
    ISR_NOERR 213
    ISR_NOERR 214
    ISR_NOERR 215
    ISR_NOERR 216
    ISR_NOERR 217
    ISR_NOERR 218
    ISR_NOERR 219
    ISR_NOERR 220
    ISR_NOERR 221
    ISR_NOERR 222
    ISR_NOERR 223
    ISR_NOERR 224
    ISR_NOERR 225
    ISR_NOERR 226
    ISR_NOERR 227
    ISR_NOERR 228
    ISR_NOERR 229
    ISR_NOERR 230
    ISR_NOERR 231
    ISR_NOERR 232
    ISR_NOERR 233
    ISR_NOERR 234
    ISR_NOERR 235
    ISR_NOERR 236
    ISR_NOERR 237
    ISR_NOERR 238
    ISR_NOERR 239
    ISR_NOERR 240
    ISR_NOERR 241
    ISR_NOERR 242
    ISR_NOERR 243
    ISR_NOERR 244
    ISR_NOERR 245
    ISR_NOERR 246
    ISR_NOERR 247
    ISR_NOERR 248
    ISR_NOERR 249
    ISR_NOERR 250
    ISR_NOERR 251
    ISR_NOERR 252
    ISR_NOERR 253
    ISR_NOERR 254
    ISR_NOERR 255

/* スタック：0 ベクタ 8 エラーコード 16 rip 24 cs 32 rflags 40 rsp 48 ss */
isr_common:
    testq $3, 24(%rsp)
    jz kernel_trap
    swapgs
    /* カーネル用の表へ。スタックはトランポリン（入口のページ、両方の表にある） */
    movq %rax, %gs:G_URAX
    movq %cr3, %rax
    andq $-6145, %rax
    orq %gs:G_KNOFLUSH, %rax
    movq %rax, %cr3
    movq %gs:G_URAX, %rax
    movq %rax, %gs:G_SCRATCH
    movq %gs:G_TCB, %rax
    movq %rbx, 8(%rax)
    movq %rcx, 16(%rax)
    movq %rdx, 24(%rax)
    movq %rsi, 32(%rax)
    movq %rdi, 40(%rax)
    movq %rbp, 48(%rax)
    movq %r8, 56(%rax)
    movq %r9, 64(%rax)
    movq %r10, 72(%rax)
    movq %r11, 80(%rax)
    movq %r12, 88(%rax)
    movq %r13, 96(%rax)
    movq %r14, 104(%rax)
    movq %r15, 112(%rax)
    movq %gs:G_SCRATCH, %rbx
    movq %rbx, 0(%rax)
    movq 16(%rsp), %rbx
    movq %rbx, CTX_RIP(%rax)
    movq 32(%rsp), %rbx
    movq %rbx, CTX_RFLAGS(%rax)
    movq 40(%rsp), %rbx
    movq %rbx, CTX_RSP(%rax)
    movq $1, CTX_KIND(%rax)
    movq 0(%rsp), %rdi
    movq 8(%rsp), %rsi
    movq %cr2, %rdx
    movq %gs:G_KSTACK, %rsp
    xorq %rbp, %rbp
    call kura_user_trap
    jmp kura_return_to_user

/* カーネル内（アイドル中の hlt、またはカーネルの不具合）での割込み・例外 */
kernel_trap:
    pushq %rax
    pushq %rcx
    pushq %rdx
    pushq %rsi
    pushq %rdi
    pushq %r8
    pushq %r9
    pushq %r10
    pushq %r11
    /* 出口の途中（ユーザ用の表に切り替えた後）に NMI などが来たときは、カーネル用の表へ戻してから処理し、元に戻す */
    /* GS はユーザのものかもしれない（syscall の直後の swapgs より前の NMI）ので、TLB を消さないビットは CR4.PCIDE から決める */
    movq %cr3, %rax
    pushq %rax
    andq $-6145, %rax
    movq %cr4, %rcx
    btq $17, %rcx
    jnc 1f
    btsq $63, %rax
1:  movq %rax, %cr3
    movq 80(%rsp), %rdi
    movq 88(%rsp), %rsi
    leaq 96(%rsp), %rdx
    movq %cr2, %rcx
    call kura_kernel_trap
    popq %rax
    movq %cr4, %rcx
    btq $17, %rcx
    jnc 1f
    btsq $63, %rax
1:  movq %rax, %cr3
    popq %r11
    popq %r10
    popq %r9
    popq %r8
    popq %rdi
    popq %rsi
    popq %rdx
    popq %rcx
    popq %rax
    addq $16, %rsp
    iretq

/* ---------------- ユーザへ戻る ---------------- */
    .globl kura_return_to_user
kura_return_to_user:
    call kura_prepare_return
    /* RAX = 次に動かすスレッドの TCB（仮想アドレス）。GS の現在の TCB も更新済み。CR3 はその VSpace のカーネル用の表 */
    movq %rax, %rsp
    cmpq $0, CTX_KIND(%rsp)
    jne 2f
    movq CTX_RIP(%rsp), %rcx
    movabsq $0x00007fffffffffff, %rdx
    cmpq %rdx, %rcx
    ja 2f
    /* sysretq：RCX = rip、R11 = rflags（syscall 命令の規約どおり、この2つは呼出し側で破壊される） */
    movq CTX_RFLAGS(%rsp), %r11
    movq 8(%rsp), %rbx
    movq 24(%rsp), %rdx
    movq 32(%rsp), %rsi
    movq 40(%rsp), %rdi
    movq 48(%rsp), %rbp
    movq 56(%rsp), %r8
    movq 64(%rsp), %r9
    movq 72(%rsp), %r10
    movq 88(%rsp), %r12
    movq 96(%rsp), %r13
    movq 104(%rsp), %r14
    movq 112(%rsp), %r15
    /* 最後の 2 語（rax・rsp）は入口のページへ移す（ユーザ用の表に切り替えた後も読める） */
    movq 0(%rsp), %rax
    movq %rax, %gs:G_URAX
    movq CTX_RSP(%rsp), %rax
    movq %rax, %gs:G_URSP
    /* ユーザへ戻る前に CPU バッファを消去する（MDS 対策、SR-06） */
    verw kura_user_ds(%rip)
    movq %cr3, %rax
    orq $0x1800, %rax
    orq %gs:G_UNOFLUSH, %rax
    movq %rax, %cr3
    movq %gs:G_URSP, %rsp
    movq %gs:G_URAX, %rax
    swapgs
    sysretq
2:
    /* iretq：割込みで止まったスレッドや新しいスレッドは全レジスタを復元する。フレームはトランポリンのスタックに作る */
    movq %rsp, %rax
    movq %gs:G_TRAMP, %rsp
    pushq $USER_SS
    pushq CTX_RSP(%rax)
    pushq CTX_RFLAGS(%rax)
    pushq $USER_CS
    pushq CTX_RIP(%rax)
    movq 8(%rax), %rbx
    movq 16(%rax), %rcx
    movq 24(%rax), %rdx
    movq 32(%rax), %rsi
    movq 40(%rax), %rdi
    movq 48(%rax), %rbp
    movq 56(%rax), %r8
    movq 64(%rax), %r9
    movq 72(%rax), %r10
    movq 80(%rax), %r11
    movq 88(%rax), %r12
    movq 96(%rax), %r13
    movq 104(%rax), %r14
    movq 112(%rax), %r15
    pushq 0(%rax)
    verw kura_user_ds(%rip)
    movq %cr3, %rax
    orq $0x1800, %rax
    orq %gs:G_UNOFLUSH, %rax
    movq %rax, %cr3
    popq %rax
    swapgs
    iretq

    .text
/* アイドル：割込みを許して待つ。割込みは kernel_trap で処理され、ここへ戻る */
    .globl kura_idle_wait
kura_idle_wait:
    sti
    hlt
    cli
    ret

    .section .rodata
    .globl kura_user_ds
kura_user_ds:
    .word USER_SS

    .section .data.rel.ro, "aw"
    .globl kura_isr_table
    .p2align 3
kura_isr_table:
    .quad isr0
    .quad isr1
    .quad isr2
    .quad isr3
    .quad isr4
    .quad isr5
    .quad isr6
    .quad isr7
    .quad isr8
    .quad isr9
    .quad isr10
    .quad isr11
    .quad isr12
    .quad isr13
    .quad isr14
    .quad isr15
    .quad isr16
    .quad isr17
    .quad isr18
    .quad isr19
    .quad isr20
    .quad isr21
    .quad isr22
    .quad isr23
    .quad isr24
    .quad isr25
    .quad isr26
    .quad isr27
    .quad isr28
    .quad isr29
    .quad isr30
    .quad isr31
    .quad isr32
    .quad isr33
    .quad isr34
    .quad isr35
    .quad isr36
    .quad isr37
    .quad isr38
    .quad isr39
    .quad isr40
    .quad isr41
    .quad isr42
    .quad isr43
    .quad isr44
    .quad isr45
    .quad isr46
    .quad isr47
    .quad isr48
    .quad isr49
    .quad isr50
    .quad isr51
    .quad isr52
    .quad isr53
    .quad isr54
    .quad isr55
    .quad isr56
    .quad isr57
    .quad isr58
    .quad isr59
    .quad isr60
    .quad isr61
    .quad isr62
    .quad isr63
    .quad isr64
    .quad isr65
    .quad isr66
    .quad isr67
    .quad isr68
    .quad isr69
    .quad isr70
    .quad isr71
    .quad isr72
    .quad isr73
    .quad isr74
    .quad isr75
    .quad isr76
    .quad isr77
    .quad isr78
    .quad isr79
    .quad isr80
    .quad isr81
    .quad isr82
    .quad isr83
    .quad isr84
    .quad isr85
    .quad isr86
    .quad isr87
    .quad isr88
    .quad isr89
    .quad isr90
    .quad isr91
    .quad isr92
    .quad isr93
    .quad isr94
    .quad isr95
    .quad isr96
    .quad isr97
    .quad isr98
    .quad isr99
    .quad isr100
    .quad isr101
    .quad isr102
    .quad isr103
    .quad isr104
    .quad isr105
    .quad isr106
    .quad isr107
    .quad isr108
    .quad isr109
    .quad isr110
    .quad isr111
    .quad isr112
    .quad isr113
    .quad isr114
    .quad isr115
    .quad isr116
    .quad isr117
    .quad isr118
    .quad isr119
    .quad isr120
    .quad isr121
    .quad isr122
    .quad isr123
    .quad isr124
    .quad isr125
    .quad isr126
    .quad isr127
    .quad isr128
    .quad isr129
    .quad isr130
    .quad isr131
    .quad isr132
    .quad isr133
    .quad isr134
    .quad isr135
    .quad isr136
    .quad isr137
    .quad isr138
    .quad isr139
    .quad isr140
    .quad isr141
    .quad isr142
    .quad isr143
    .quad isr144
    .quad isr145
    .quad isr146
    .quad isr147
    .quad isr148
    .quad isr149
    .quad isr150
    .quad isr151
    .quad isr152
    .quad isr153
    .quad isr154
    .quad isr155
    .quad isr156
    .quad isr157
    .quad isr158
    .quad isr159
    .quad isr160
    .quad isr161
    .quad isr162
    .quad isr163
    .quad isr164
    .quad isr165
    .quad isr166
    .quad isr167
    .quad isr168
    .quad isr169
    .quad isr170
    .quad isr171
    .quad isr172
    .quad isr173
    .quad isr174
    .quad isr175
    .quad isr176
    .quad isr177
    .quad isr178
    .quad isr179
    .quad isr180
    .quad isr181
    .quad isr182
    .quad isr183
    .quad isr184
    .quad isr185
    .quad isr186
    .quad isr187
    .quad isr188
    .quad isr189
    .quad isr190
    .quad isr191
    .quad isr192
    .quad isr193
    .quad isr194
    .quad isr195
    .quad isr196
    .quad isr197
    .quad isr198
    .quad isr199
    .quad isr200
    .quad isr201
    .quad isr202
    .quad isr203
    .quad isr204
    .quad isr205
    .quad isr206
    .quad isr207
    .quad isr208
    .quad isr209
    .quad isr210
    .quad isr211
    .quad isr212
    .quad isr213
    .quad isr214
    .quad isr215
    .quad isr216
    .quad isr217
    .quad isr218
    .quad isr219
    .quad isr220
    .quad isr221
    .quad isr222
    .quad isr223
    .quad isr224
    .quad isr225
    .quad isr226
    .quad isr227
    .quad isr228
    .quad isr229
    .quad isr230
    .quad isr231
    .quad isr232
    .quad isr233
    .quad isr234
    .quad isr235
    .quad isr236
    .quad isr237
    .quad isr238
    .quad isr239
    .quad isr240
    .quad isr241
    .quad isr242
    .quad isr243
    .quad isr244
    .quad isr245
    .quad isr246
    .quad isr247
    .quad isr248
    .quad isr249
    .quad isr250
    .quad isr251
    .quad isr252
    .quad isr253
    .quad isr254
    .quad isr255

    .section .bss
    .p2align 12
boot_stack:
    .skip 65536
boot_stack_top:

    .text
/* 戻りアドレスの予測（RSB）を埋め直す（Spectre v2・SpectreRSB、spec.tsr）。32 回の call で、どれも投機的に戻ると
 * pause; lfence の輪に捕まる場所を積み、最後にスタックを元に戻す。呼出し元の戻りアドレスは最後の ret で正しく使われる */
    .globl kura_rsb_fill
kura_rsb_fill:
    movl $16, %ecx
1:  call 2f
3:  pause
    lfence
    jmp 3b
2:  call 4f
5:  pause
    lfence
    jmp 5b
4:  decl %ecx
    jnz 1b
    addq $256, %rsp
    lfence
    ret

/* Tsurugi から割込み入口・syscall 入口のアドレスを得るための補助 */
    .globl kura_isr_addr
kura_isr_addr:
    leaq kura_isr_table(%rip), %rax
    movq (%rax,%rdi,8), %rax
    ret
    .globl kura_kpti_text_start
kura_kpti_text_start:
    leaq __kpti_text_start(%rip), %rax
    ret
    .globl kura_kpti_text_end
kura_kpti_text_end:
    leaq __kpti_text_end(%rip), %rax
    ret
    .globl kura_syscall_addr
kura_syscall_addr:
    leaq kura_syscall_entry(%rip), %rax
    ret
/* GDT を読み込み、セグメントを設定し直す（RDI = GDTR の記述子） */
    .globl kura_load_gdt
kura_load_gdt:
    lgdt (%rdi)
    pushq $0x08
    leaq 1f(%rip), %rax
    pushq %rax
    lretq
1:  movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    xorw %ax, %ax
    movw %ax, %fs
    movw %ax, %gs
    movw $0x28, %ax
    ltr %ax
    ret
    .globl kura_load_idt
kura_load_idt:
    lidt (%rdi)
    ret

/* ---------------- AP の起動（基本設計書 6.3） ----------------
 * kura_tramp_start〜kura_tramp_end を物理 0x8000 に写して STARTUP IPI で実行させる。
 * 実アドレスモード → 保護モード → ロングモードへ移り、パラメータ（0x8F00〜）のスタックでカーネルの kura_ap_entry へ飛ぶ。
 * パラメータ：0x8F00 CR3（4 GiB 未満、0x8000 を恒等写像した一時的な表） 0x8F08 スタックの先頭 0x8F10 コア番号 0x8F18 入口
 */
    .set TRAMP, 0x8000
    .text
    .code16
    .globl kura_tramp_start
kura_tramp_start:
    cli
    cld
    xorw %ax, %ax
    movw %ax, %ds
    lgdtl (tramp_gdtr - kura_tramp_start + TRAMP)
    movl %cr0, %eax
    orl $1, %eax
    movl %eax, %cr0
    ljmpl $0x08, $(tramp32 - kura_tramp_start + TRAMP)
    .code32
tramp32:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movl %cr4, %eax
    orl $0x20, %eax
    movl %eax, %cr4
    movl (TRAMP + 0xF00), %eax
    movl %eax, %cr3
    movl $0xC0000080, %ecx
    rdmsr
    orl $0x900, %eax
    wrmsr
    movl %cr0, %eax
    orl $0x80010001, %eax
    movl %eax, %cr0
    ljmpl $0x18, $(tramp64 - kura_tramp_start + TRAMP)
    .code64
tramp64:
    movw $0x10, %ax
    movw %ax, %ds
    movw %ax, %es
    movw %ax, %ss
    movq (TRAMP + 0xF08), %rsp
    movq (TRAMP + 0xF10), %rdi
    movq (TRAMP + 0xF18), %rax
    /* 間接分岐を使わずにカーネルへ移る（カーネルに間接分岐を置かない、Spectre v2） */
    pushq %rax
    ret
    .p2align 3
tramp_gdt:
    .quad 0
    .quad 0x00CF9A000000FFFF
    .quad 0x00CF92000000FFFF
    .quad 0x00AF9A000000FFFF
tramp_gdtr:
    .word 4 * 8 - 1
    .long tramp_gdt - kura_tramp_start + TRAMP
    .globl kura_tramp_end
kura_tramp_end:

    .text
    .globl kura_tramp_addr
kura_tramp_addr:
    leaq kura_tramp_start(%rip), %rax
    ret
    .globl kura_tramp_len
kura_tramp_len:
    leaq kura_tramp_end(%rip), %rax
    leaq kura_tramp_start(%rip), %rdx
    subq %rdx, %rax
    ret
    .globl kura_ap_entry_addr
kura_ap_entry_addr:
    leaq kura_ap_entry(%rip), %rax
    ret
/* AP の 64 ビットの入口：RSP は AP のカーネルスタック、RDI はコア番号 */
kura_ap_entry:
    xorq %rbp, %rbp
    call kura_ap_main
1:  cli
    hlt
    jmp 1b

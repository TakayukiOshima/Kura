/* Kura カーネルの AArch64 の入口（LR-10）：起動（EL1 へ、MMU の有効化、物理メモリの写像）、例外の入口の表、
   ユーザのレジスタの退避と復帰。TCB の ctx の添字は ipc.tsr の名前（RAX など）で、AArch64 のレジスタを次のように割り当てる：
     x8 → RAX(0)（syscall の番号・結果）  x0 → RDI(5)  x1 → RSI(4)  x2 → RDX(3)  x3 → R8(7)  x4 → R9(8)  x5 → R10(9)
     x6 → R12(11)  x7 → R13(12)  ELR → RIP(15)  SPSR → RFLAGS(16)  SP_EL0 → RSP(17)  TPIDR_EL0 → 18（TLS）
   残りの x9〜x30 は TCB の 2 KiB 目（TCB_FPU_OFFSET）から順に置く */

#define OFF 0xFFFF000000000000

    .section .text.boot, "ax"
    .global _start
_start:
    msr daifset, #0xf
    mov x19, x0                         /* Device Tree（ELF のカーネルでは QEMU は渡さない） */
    mrs x1, CurrentEL
    lsr x1, x1, #2
    cmp x1, #2
    b.ne 1f
    /* EL2 から始まったら EL1 へ下りる（EL1 は AArch64、物理タイマを使える） */
    mov x1, #(1 << 31)
    msr hcr_el2, x1
    mov x1, #3
    msr cnthctl_el2, x1
    msr cntvoff_el2, xzr
    mov x1, #0x3c5
    msr spsr_el2, x1
    adr x1, 1f
    msr elr_el2, x1
    eret
1:
    /* L1：1 GiB のブロック 4 つ（0〜1 GiB はデバイス、1〜4 GiB は通常のメモリ）。EL1 だけが触れ、EL0 は実行できない */
    adrp x20, boot_l1
    mov x2, #0
2:  lsl x3, x2, #30
    mov x4, #0x401                      /* AF | ブロック */
    orr x3, x3, x4
    cbz x2, 3f
    orr x3, x3, #(1 << 2)               /* AttrIndx 1（通常のメモリ） */
    orr x3, x3, #(3 << 8)               /* 内側の共有 */
3:  orr x3, x3, #(1 << 54)              /* UXN */
    str x3, [x20, x2, lsl #3]
    add x2, x2, #1
    cmp x2, #4
    b.ne 2b
    adrp x21, boot_l0_hi
    adrp x22, boot_l0_lo
    orr x3, x20, #3
    str x3, [x21]
    str x3, [x22]
    /* MAIR：0 = Device-nGnRnE、1 = 通常のメモリ（書き戻し） */
    mov x1, #0xff00
    msr mair_el1, x1
    /* TCR：T0SZ = T1SZ = 16（48 ビット）、4 KiB、書き戻しのキャッシュ、内側の共有、IPS = PARange、16 ビットの ASID */
    ldr x1, =((16) | (1 << 8) | (1 << 10) | (3 << 12) | (16 << 16) | (1 << 24) | (1 << 26) | (3 << 28) | (2 << 30) | (1 << 36))
    mrs x2, id_aa64mmfr0_el1
    and x2, x2, #7
    orr x1, x1, x2, lsl #32
    msr tcr_el1, x1
    msr ttbr0_el1, x22
    msr ttbr1_el1, x21
    isb
    tlbi vmalle1
    dsb ish
    isb
    mrs x1, sctlr_el1
    orr x1, x1, #1                      /* M */
    orr x1, x1, #(1 << 2)               /* C */
    orr x1, x1, #(1 << 12)              /* I */
    bic x1, x1, #(1 << 1)               /* A（整列の検査）なし */
    msr sctlr_el1, x1
    isb
    ldr x1, =high
    br x1

    .section .data.boot, "aw"
    .balign 4096
boot_l0_hi: .space 4096
boot_l0_lo: .space 4096
boot_l1:    .space 4096

    .text
high:
    ldr x1, =kura_stack_top
    mov sp, x1
    ldr x1, =__bss_start
    ldr x2, =__bss_end
4:  cmp x1, x2
    b.hs 5f
    str xzr, [x1], #8
    b 4b
5:  mov x0, x19
    mov x1, x22                         /* カーネルの最上位の表（TTBR0 の恒等写像。boot.init が外す） */
    bl kura_port_main
6:  wfi
    b 6b

/* ---------------- 例外の入口の表 ---------------- */
    .balign 2048
    .global kura_vectors
kura_vectors:
    .balign 0x80
    b kfault                            /* 現在の EL、SP0：同期 */
    .balign 0x80
    b kfault
    .balign 0x80
    b kfault
    .balign 0x80
    b kfault
    .balign 0x80
    b kfault                            /* 現在の EL、SPx：同期 */
    .balign 0x80
    b kirq                              /* 割込み（アイドルで待つ間） */
    .balign 0x80
    b kfault
    .balign 0x80
    b kfault
    .balign 0x80
    stp x0, x1, [sp, #-16]!             /* EL0（AArch64）：同期（svc・フォールト） */
    mov x0, #0
    b user_entry
    .balign 0x80
    stp x0, x1, [sp, #-16]!             /* EL0：割込み */
    mov x0, #1
    b user_entry
    .balign 0x80
    b kfault
    .balign 0x80
    b kfault
    .balign 0x80
    b kfault                            /* EL0（AArch32）：使わない */
    .balign 0x80
    b kfault
    .balign 0x80
    b kfault
    .balign 0x80
    b kfault

kfault:
    mrs x0, esr_el1
    mrs x1, far_el1
    mrs x2, elr_el1
    bl kura_port_kernel_fault
    b kfault

kirq:
    sub sp, sp, #(24 * 8)
    stp x0, x1, [sp, #0]
    stp x2, x3, [sp, #16]
    stp x4, x5, [sp, #32]
    stp x6, x7, [sp, #48]
    stp x8, x9, [sp, #64]
    stp x10, x11, [sp, #80]
    stp x12, x13, [sp, #96]
    stp x14, x15, [sp, #112]
    stp x16, x17, [sp, #128]
    stp x18, x29, [sp, #144]
    mrs x0, elr_el1
    mrs x1, spsr_el1
    stp x30, x0, [sp, #160]
    str x1, [sp, #176]
    bl kura_port_kernel_irq
    ldr x1, [sp, #176]
    ldp x30, x0, [sp, #160]
    msr elr_el1, x0
    msr spsr_el1, x1
    ldp x18, x29, [sp, #144]
    ldp x16, x17, [sp, #128]
    ldp x14, x15, [sp, #112]
    ldp x12, x13, [sp, #96]
    ldp x10, x11, [sp, #80]
    ldp x8, x9, [sp, #64]
    ldp x6, x7, [sp, #48]
    ldp x4, x5, [sp, #32]
    ldp x2, x3, [sp, #16]
    ldp x0, x1, [sp, #0]
    add sp, sp, #(24 * 8)
    eret

/* ユーザからの例外：x0 = 種類（0 = 同期、1 = 割込み）、ユーザの x0・x1 はスタックに */
user_entry:
    ldr x1, =kura_current_tcb
    ldr x1, [x1]
    str x2, [x1, #24]
    str x3, [x1, #56]
    str x4, [x1, #64]
    str x5, [x1, #72]
    str x6, [x1, #88]
    str x7, [x1, #96]
    str x8, [x1, #0]
    add x2, x1, #2048
    stp x9, x10, [x2, #0]
    stp x11, x12, [x2, #16]
    stp x13, x14, [x2, #32]
    stp x15, x16, [x2, #48]
    stp x17, x18, [x2, #64]
    stp x19, x20, [x2, #80]
    stp x21, x22, [x2, #96]
    stp x23, x24, [x2, #112]
    stp x25, x26, [x2, #128]
    stp x27, x28, [x2, #144]
    stp x29, x30, [x2, #160]
    ldp x2, x3, [sp], #16
    str x2, [x1, #40]
    str x3, [x1, #32]
    mrs x2, elr_el1
    str x2, [x1, #120]
    mrs x2, spsr_el1
    str x2, [x1, #128]
    mrs x2, sp_el0
    str x2, [x1, #136]
    mrs x2, tpidr_el0
    str x2, [x1, #144]
    mrs x1, esr_el1
    mrs x2, far_el1
    bl kura_port_trap
    /* そのまま下の kura_return_to_user へ */

/* 次のスレッドを決めて、そのレジスタを戻してユーザへ（EL0t、割込みを許す） */
    .global kura_return_to_user
kura_return_to_user:
    ldr x2, =kura_stack_top
    mov sp, x2
    bl kura_prepare_return
    ldr x2, [x0, #120]
    msr elr_el1, x2
    msr spsr_el1, xzr
    ldr x2, [x0, #136]
    msr sp_el0, x2
    ldr x2, [x0, #144]
    msr tpidr_el0, x2
    add x1, x0, #2048
    ldp x9, x10, [x1, #0]
    ldp x11, x12, [x1, #16]
    ldp x13, x14, [x1, #32]
    ldp x15, x16, [x1, #48]
    ldp x17, x18, [x1, #64]
    ldp x19, x20, [x1, #80]
    ldp x21, x22, [x1, #96]
    ldp x23, x24, [x1, #112]
    ldp x25, x26, [x1, #128]
    ldp x27, x28, [x1, #144]
    ldp x29, x30, [x1, #160]
    ldr x8, [x0, #0]
    ldr x7, [x0, #96]
    ldr x6, [x0, #88]
    ldr x5, [x0, #72]
    ldr x4, [x0, #64]
    ldr x3, [x0, #56]
    ldr x2, [x0, #24]
    ldr x1, [x0, #32]
    ldr x0, [x0, #40]
    dsb ish
    eret

/* 記号のアドレス（Tsurugi から） */
    .global kura_vectors_addr
kura_vectors_addr:
    ldr x0, =kura_vectors
    ret
    .global kura_kernel_start
kura_kernel_start:
    ldr x0, =__kernel_start
    ret
    .global kura_kernel_end
kura_kernel_end:
    ldr x0, =__kernel_end
    ret

/* アイドル：割込みを止めたまま待ち（保留の割込みで起きる）、許して受け取ってから止め直して戻る */
    .global kura_idle_wait
kura_idle_wait:
    dsb sy
    wfi
    msr daifclr, #2
    isb
    msr daifset, #2
    ret

    .bss
    .balign 16
    .space 65536
    .global kura_stack_top
kura_stack_top:

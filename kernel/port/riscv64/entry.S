/* Kura カーネルの RISC-V（RV64、S モード）の入口（LR-10）：起動（Sv48 の有効化、物理メモリの写像）、例外の入口、
   ユーザのレジスタの退避と復帰。TCB の ctx の添字は ipc.tsr の名前（RAX など）で、RISC-V のレジスタを次のように割り当てる：
     a7 → RAX(0)（syscall の番号・結果）  a0 → RDI(5)  a1 → RSI(4)  a2 → RDX(3)  a3 → R8(7)  a4 → R9(8)  a5 → R10(9)
     a6 → R12(11)  t0 → R13(12)  sepc → RIP(15)  sstatus → RFLAGS(16)  sp → RSP(17)  tp → 18（TLS）
   残りの ra・gp・t1・t2・s0〜s11・t3〜t6 は TCB の 2 KiB 目（TCB_FPU_OFFSET）から順に置く。
   sscratch はユーザ空間にいる間は現在の TCB の仮想アドレス、カーネルの中では 0 */

    .section .text.boot, "ax"
    .global _start
_start:
    /* OpenSBI：a0 = hart の番号、a1 = Device Tree の物理アドレス */
    csrw sie, zero
    csrci sstatus, 2
    mv s0, a1
    lla s1, boot_root
    lla s2, boot_l3
    /* L3：1 GiB のページ 4 つ（物理 0〜4 GiB）。V R W X G A D、U なし（属性は PMA が決める） */
    li t0, 0
    li t3, 4
1:  slli t1, t0, 28
    ori t1, t1, 0xEF
    slli t2, t0, 3
    add t2, t2, s2
    sd t1, 0(t2)
    addi t0, t0, 1
    bne t0, t3, 1b
    /* 最上位の表：0 番（恒等写像。boot.init が外す）と 256 番（0xFFFF_8000_0000_0000〜）が同じ L3 を指す */
    srli t1, s2, 12
    slli t1, t1, 10
    ori t1, t1, 1
    sd t1, 0(s1)
    addi t2, s1, 2047
    sd t1, 1(t2)
    /* satp：Sv48（MODE = 9）、ASID 0 */
    srli t0, s1, 12
    li t1, 9
    slli t1, t1, 60
    or t0, t0, t1
    sfence.vma zero, zero
    csrw satp, t0
    sfence.vma zero, zero
    lla t0, high_addr
    ld t0, 0(t0)
    jr t0
    .balign 8
high_addr: .dword high

    .section .data.boot, "aw"
    .balign 4096
boot_root: .space 4096
boot_l3:   .space 4096

    .text
high:
    lla sp, kura_stack_top
    lla t0, __bss_start
    lla t1, __bss_end
2:  bgeu t0, t1, 3f
    sd zero, 0(t0)
    addi t0, t0, 8
    j 2b
3:  mv a0, s0
    mv a1, s1                           /* カーネルの最上位の表（物理アドレス） */
    call kura_port_main
4:  wfi
    j 4b

/* ---------------- 例外の入口（stvec、直接モード） ---------------- */
    .balign 4
kura_trap:
    csrrw sp, sscratch, sp
    beqz sp, ktrap
    /* ユーザから：sp = 現在の TCB、sscratch = ユーザの sp */
    sd a7, 0(sp)
    sd a2, 24(sp)
    sd a1, 32(sp)
    sd a0, 40(sp)
    sd a3, 56(sp)
    sd a4, 64(sp)
    sd a5, 72(sp)
    sd a6, 88(sp)
    sd t0, 96(sp)
    sd tp, 144(sp)
    csrr t0, sscratch
    sd t0, 136(sp)
    csrr t0, sepc
    sd t0, 120(sp)
    csrr t0, sstatus
    sd t0, 128(sp)
    addi t0, sp, 2047
    addi t0, t0, 1
    sd ra, 0(t0)
    sd gp, 8(t0)
    sd t1, 16(t0)
    sd t2, 24(t0)
    sd s0, 32(t0)
    sd s1, 40(t0)
    sd s2, 48(t0)
    sd s3, 56(t0)
    sd s4, 64(t0)
    sd s5, 72(t0)
    sd s6, 80(t0)
    sd s7, 88(t0)
    sd s8, 96(t0)
    sd s9, 104(t0)
    sd s10, 112(t0)
    sd s11, 120(t0)
    sd t3, 128(t0)
    sd t4, 136(t0)
    sd t5, 144(t0)
    sd t6, 152(t0)
    csrw sscratch, zero
    lla sp, kura_stack_top
    csrr a1, scause
    csrr a2, stval
    srli a0, a1, 63                     /* 1 なら割込み */
    slli a1, a1, 1
    srli a1, a1, 1
    call kura_port_trap
    /* そのまま下の kura_return_to_user へ */

/* 次のスレッドを決めて、そのレジスタを戻してユーザへ（U モード、割込みを許す） */
    .global kura_return_to_user
kura_return_to_user:
    lla sp, kura_stack_top
    call kura_prepare_return
    csrw sscratch, a0
    ld t0, 120(a0)
    csrw sepc, t0
    li t0, 0x100                        /* SPP = U */
    csrc sstatus, t0
    li t0, 0x20                         /* SPIE */
    csrs sstatus, t0
    addi t0, a0, 2047
    addi t0, t0, 1
    ld ra, 0(t0)
    ld gp, 8(t0)
    ld t1, 16(t0)
    ld t2, 24(t0)
    ld s0, 32(t0)
    ld s1, 40(t0)
    ld s2, 48(t0)
    ld s3, 56(t0)
    ld s4, 64(t0)
    ld s5, 72(t0)
    ld s6, 80(t0)
    ld s7, 88(t0)
    ld s8, 96(t0)
    ld s9, 104(t0)
    ld s10, 112(t0)
    ld s11, 120(t0)
    ld t3, 128(t0)
    ld t4, 136(t0)
    ld t5, 144(t0)
    ld t6, 152(t0)
    ld tp, 144(a0)
    ld sp, 136(a0)
    ld a7, 0(a0)
    ld a6, 88(a0)
    ld a5, 72(a0)
    ld a4, 64(a0)
    ld a3, 56(a0)
    ld a2, 24(a0)
    ld a1, 32(a0)
    ld t0, 96(a0)
    ld a0, 40(a0)
    sret

/* カーネルの中（アイドルで待つ間の割込み、カーネルの誤り）：sp を戻し、呼び出し側が保存するレジスタを退避する */
ktrap:
    csrrw sp, sscratch, sp
    addi sp, sp, -160
    sd ra, 0(sp)
    sd t0, 8(sp)
    sd t1, 16(sp)
    sd t2, 24(sp)
    sd a0, 32(sp)
    sd a1, 40(sp)
    sd a2, 48(sp)
    sd a3, 56(sp)
    sd a4, 64(sp)
    sd a5, 72(sp)
    sd a6, 80(sp)
    sd a7, 88(sp)
    sd t3, 96(sp)
    sd t4, 104(sp)
    sd t5, 112(sp)
    sd t6, 120(sp)
    csrr t0, sepc
    sd t0, 128(sp)
    csrr t0, sstatus
    sd t0, 136(sp)
    csrr a0, scause
    bltz a0, 5f
    csrr a1, stval
    csrr a2, sepc
    call kura_port_kernel_fault
5:  call kura_port_kernel_irq
    ld t0, 136(sp)
    csrw sstatus, t0
    ld t0, 128(sp)
    csrw sepc, t0
    ld ra, 0(sp)
    ld t0, 8(sp)
    ld t1, 16(sp)
    ld t2, 24(sp)
    ld a0, 32(sp)
    ld a1, 40(sp)
    ld a2, 48(sp)
    ld a3, 56(sp)
    ld a4, 64(sp)
    ld a5, 72(sp)
    ld a6, 80(sp)
    ld a7, 88(sp)
    ld t3, 96(sp)
    ld t4, 104(sp)
    ld t5, 112(sp)
    ld t6, 120(sp)
    addi sp, sp, 160
    sret

/* 記号のアドレス（Tsurugi から） */
    .global kura_trap_addr
kura_trap_addr:
    lla a0, kura_trap
    ret
    .global kura_kernel_start
kura_kernel_start:
    lla a0, __kernel_start
    ret
    .global kura_kernel_end
kura_kernel_end:
    lla a0, __kernel_end
    ret

/* アイドル：割込みを止めたまま待ち（保留の割込みで起きる）、許して受け取ってから止め直して戻る */
    .global kura_idle_wait
kura_idle_wait:
    wfi
    csrsi sstatus, 2
    nop
    csrci sstatus, 2
    ret

    .bss
    .balign 16
    .space 65536
    .global kura_stack_top
kura_stack_top:

/* Kura カーネル（RISC-V、QEMU の virt）。_start と起動用の表は物理アドレスで動く .boot に、残りは物理メモリの写像の中の
   仮想アドレス（0xFFFF_8000_0000_0000 + 物理アドレス、Sv48 の上半分）に置く。OpenSBI は 0x8020_0000 に飛ぶ */
ENTRY(_start)
OFF = 0xFFFF800000000000;
SECTIONS {
    . = 0x80200000;
    .boot : { KEEP(*(.text.boot)) . = ALIGN(4096); KEEP(*(.data.boot)) }
    . = ALIGN(4096) + OFF;
    __kernel_start = . ;
    .text : AT(ADDR(.text) - OFF) { *(.text .text.*) }
    .rodata : AT(ADDR(.rodata) - OFF) { *(.rodata .rodata.* .srodata .srodata.*) }
    .data : AT(ADDR(.data) - OFF) { *(.data .data.* .sdata .sdata.*) }
    .bss : AT(ADDR(.bss) - OFF) { __bss_start = .; *(.sbss .sbss.* .bss .bss.* COMMON) . = ALIGN(16); __bss_end = .; }
    . = ALIGN(4096);
    __kernel_end = . ;
    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) *(.riscv.attributes) }
}

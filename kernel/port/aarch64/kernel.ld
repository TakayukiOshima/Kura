/* Kura カーネル（AArch64、QEMU の virt）。_start と起動用の表は物理アドレスで動く .boot に、残りは物理メモリの写像の中の
   仮想アドレス（0xFFFF_0000_0000_0000 + 物理アドレス）に置く。QEMU は ELF をプログラムヘッダの物理アドレスに読み込む */
ENTRY(_start)
OFF = 0xFFFF000000000000;
SECTIONS {
    . = 0x40200000;
    .boot : { KEEP(*(.text.boot)) . = ALIGN(4096); KEEP(*(.data.boot)) }
    . = ALIGN(4096) + OFF;
    __kernel_start = . ;
    .text : AT(ADDR(.text) - OFF) { *(.text .text.*) }
    .rodata : AT(ADDR(.rodata) - OFF) { *(.rodata .rodata.*) }
    .data : AT(ADDR(.data) - OFF) { *(.data .data.*) }
    .bss : AT(ADDR(.bss) - OFF) { __bss_start = .; *(.bss .bss.* COMMON) . = ALIGN(16); __bss_end = .; }
    . = ALIGN(4096);
    __kernel_end = . ;
    /DISCARD/ : { *(.comment) *(.note*) *(.eh_frame*) }
}

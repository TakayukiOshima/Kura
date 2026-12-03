/* Kura カーネルのリンカスクリプト（LR-03）。位置独立（PIE）で 0 番地に置き、ブートローダが乱数で決めた位置へ再配置する。
   コード（RX）・読取専用データ（R）・データ（RW）を別々の 4 KiB 境界のセグメントに分け、W^X にする（SR-04） */
ENTRY(_start)
PHDRS {
    text PT_LOAD FLAGS(5);
    rodata PT_LOAD FLAGS(4);
    data PT_LOAD FLAGS(6);
    dynamic PT_DYNAMIC FLAGS(4);
}
SECTIONS {
    . = 0;
    /* .text.kpti：入口と出口のコード。KPTI でユーザの表にも置くので、他のコードとページを分ける */
    .text : ALIGN(4096) { *(.text.entry) . = ALIGN(4096); __kpti_text_start = .; *(.text.kpti) . = ALIGN(4096); __kpti_text_end = .; *(.text .text.*) } :text
    . = ALIGN(4096);
    .rodata : ALIGN(4096) { *(.rodata .rodata.*) } :rodata
    .rela.dyn : { *(.rela.dyn) *(.rela.*) } :rodata
    .dynsym : { *(.dynsym) } :rodata
    .dynstr : { *(.dynstr) } :rodata
    .hash : { *(.hash) } :rodata
    .gnu.hash : { *(.gnu.hash) } :rodata
    .dynamic : { *(.dynamic) } :rodata :dynamic
    . = ALIGN(4096);
    .data : ALIGN(4096) { *(.data .data.*) *(.got .got.*) } :data
    .bss : ALIGN(4096) { *(.bss .bss.*) *(COMMON) } :data
    . = ALIGN(4096);
    __kernel_end = .;
    /DISCARD/ : { *(.comment) *(.note .note.*) *(.eh_frame*) *(.interp) }
}

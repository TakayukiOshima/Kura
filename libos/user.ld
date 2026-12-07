/* Kura のユーザプログラムのリンカスクリプト。コード（RX）・読取専用（R）・データ（RW）を別ページに分ける（W^X） */
ENTRY(_start)
PHDRS {
    text PT_LOAD FLAGS(5);
    rodata PT_LOAD FLAGS(4);
    data PT_LOAD FLAGS(6);
    /* PT_GNU_PROPERTY：Intel CET の対応（IBT・SHSTK）。root task がこれを見てシャドースタックと IBT を有効にする（SR-05） */
    prop 0x6474e553 FLAGS(4);
}
SECTIONS {
    . = 0x400000;
    .text : ALIGN(4096) { *(.text .text.*) } :text
    . = ALIGN(4096);
    .rodata : ALIGN(4096) { *(.rodata .rodata.*) } :rodata
    .note.gnu.property : ALIGN(8) { *(.note.gnu.property) } :rodata :prop
    . = ALIGN(4096);
    .data : ALIGN(4096) { *(.data .data.*) *(.got .got.*) } :data
    .bss : ALIGN(16) { *(.bss .bss.*) *(COMMON) } :data
    /DISCARD/ : { *(.comment) *(.note .note.*) *(.eh_frame*) *(.dynamic) *(.dynsym) *(.dynstr) *(.hash) *(.gnu.hash) *(.interp) *(.rela.*) }
}

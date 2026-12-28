ENTRY(guest_entry)

SECTIONS
{
	. = 0x0;
	.text.entry : {
		*(.text.entry)
	}
	. = 0x400;
	.text.ctl_entry : {
		*(.text.ctl_entry)
	}
	.text : ALIGN(2048) {
		*(.text .text.*)
	}
	.rodata : ALIGN(16) {
		*(.rodata .rodata.*)
	}
	.data : ALIGN(16) {
		*(.data .data.*)
	}
	.bss : ALIGN(16) {
		__bss_start = .;
		*(.bss .bss.*)
		*(COMMON)
		__bss_end = .;
	}
	/DISCARD/ : {
		*(.comment)
		*(.eh_frame*)
		*(.note*)
	}
}

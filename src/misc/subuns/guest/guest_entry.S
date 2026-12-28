// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

	.section .text.entry, "ax"
	.globl	guest_entry
	.type	guest_entry, %function
guest_entry:
	hint	#34
	mov	x0, #-22
	ret
	.size	guest_entry, . - guest_entry

	.section .text.ctl_entry, "ax"
	.globl	guest_ctl_entry
	.type	guest_ctl_entry, %function
guest_ctl_entry:
	hint	#34
	b	guest_ctl_main
	.size	guest_ctl_entry, . - guest_ctl_entry

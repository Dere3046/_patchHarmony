// SPDX-License-Identifier: GPL-2.0-only
/*
 * Copyright (C) 2026 dere3046
 */

	.text
	.align	2

	.globl	subuns_world_call
	.type	subuns_world_call, %function
subuns_world_call:
	hint	#34
	stp	x19, x20, [x0, #0]
	stp	x21, x22, [x0, #16]
	stp	x23, x24, [x0, #32]
	stp	x25, x26, [x0, #48]
	stp	x27, x28, [x0, #64]
	stp	x29, x30, [x0, #80]
	mov	x10, sp
	str	x10, [x0, #96]
	str	x18, [x0, #104]

	mov	x19, x0
	mov	x20, x1
	mov	x21, x2

	add	x0, x19, #344
	add	x1, x19, #256
	bl	subuns_enter

	str	x0, [x19, #240]
	msr	daifset, #0xf
	mrs	x10, tpidr_el0
	str	x10, [x19, #216]
	mrs	x10, tpidrro_el0
	str	x10, [x19, #224]

	ldr	x10, [x19, #248]
	mov	sp, x10
	mov	x0, x21
	blr	x20

	mov	x22, x0
	ldr	x10, [x19, #216]
	msr	tpidr_el0, x10
	ldr	x10, [x19, #224]
	msr	tpidrro_el0, x10
	ldr	x18, [x19, #104]
	ldr	x10, [x19, #96]
	mov	sp, x10

	ldr	x0, [x19, #240]
	add	x1, x19, #256
	bl	subuns_leave

	mov	x0, x22
	mov	x9, x19
	ldp	x19, x20, [x9, #0]
	ldp	x21, x22, [x9, #16]
	ldp	x23, x24, [x9, #32]
	ldp	x25, x26, [x9, #48]
	ldp	x27, x28, [x9, #64]
	ldp	x29, x30, [x9, #80]
	ret
	.size	subuns_world_call, . - subuns_world_call

	.globl	subuns_invoke_syscall_wrap
	.type	subuns_invoke_syscall_wrap, %function
subuns_invoke_syscall_wrap:
	hint	#34
	cmp	w1, #106
	b.ne	subuns_invoke_syscall_c
	adrp	x16, subuns_orig_invoke_fn
	ldr	x16, [x16, :lo12:subuns_orig_invoke_fn]
	cbz	x16, subuns_invoke_syscall_c
	br	x16
	.size	subuns_invoke_syscall_wrap, . - subuns_invoke_syscall_wrap

	.section .note.GNU-stack,"",@progbits

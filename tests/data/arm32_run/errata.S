@ Instructions that erratum workarounds move to veneers. After each, the
@ program writes every register to standard output, so that links with and
@ without the workarounds can be compared.
	.syntax unified
	.arch armv7-a
	.fpu vfpv3-d16

	.section .buffer,"aw",%progbits
	.balign	8
	.globl	buffer
buffer:
	.set	value, 0x3f800001
	.rept	256
	.word	value
	.set	value, value + 0x10203
	.endr
	.set	middle, buffer + 512
	.space	4096
stack:

@ Runs `insn` with `middle` in `base`, and the address after it in the word
@ at `middle` + `pc` if it loads the PC.
	.macro	check base, pc, insn:vararg
	ldr	sp, =stack
	ldr	r0, =middle
	.ifnc	\pc,none
	ldr	r1, =9f + 1
	str	r1, [r0, #\pc]
	.endif
	ldr	r1, =buffer
	vldmia	r1, {d0-d15}
	bl	same_registers
	ldr	\base, =middle
	\insn
9:	bl	dump
	.ifnc	\pc,none
	ldr	r0, =middle
	mov	r1, #0
	str	r1, [r0, #\pc]
	.endif
	.endm

	.text
	.thumb
	.globl	_start
	.type	_start, %function
	.thumb_func
_start:
	check	r0, none, ldmia.w r0, {r1-r9}
	check	r0, none, ldmia.w r0!, {r1-r9}
	check	r3, none, ldmia.w r3, {r0-r12}
	check	r9, none, ldmia.w r9, {r0-r12}
	check	r0, none, ldmdb r0, {r1-r9}
	check	r0, none, ldmdb r0!, {r1-r9}
	check	r9, none, ldmdb r9, {r0-r12}
	check	r0, none, vldmia r0, {s0-s31}
	check	r0, none, vldmia r0!, {s3-s18}
	check	r1, none, vldmia r1, {d0-d15}
	check	r2, none, vldmdb r2!, {s0-s31}
	check	r3, none, vldmdb r3!, {d1-d9}
	check	r3, none, vldmdb r3!, {s1-s11}
	check	r0, 36, ldmia.w r0, {r1-r9, pc}
	check	r0, -4, ldmdb r0, {r1-r9, pc}
	check	r0, -4, ldmdb r0!, {r1-r9, pc}
	check	r3, -4, ldmdb r3, {r0-r12, pc}
	check	r9, -4, ldmdb r9, {r0-r12, pc}
	ldr	sp, =stack
	ldr	r0, =middle
	cmp	r0, r0
	it	eq
	ldmiaeq	r0, {r1-r9}
	bl	dump
	ldr	r0, =middle
	cmp	r0, r0
	it	ne
	ldmiane	r0, {r1-r9}
	bl	dump
	ldr	r0, =buffer
	bl	vfp11
	bl	dump
	movs	r0, #0
	movs	r7, #1
	svc	#0
	.ltorg

@ Values that do not depend on where the code is.
	.thumb_func
same_registers:
	.set	value, 0x11
	.irp	reg, r0,r1,r2,r3,r4,r5,r6,r7,r8,r9,r10,r11,r12
	mov	\reg, #value
	.set	value, value + 0x11
	.endr
	bx	lr

	.thumb_func
dump:
	push	{r0-r12}
	vpush	{d0-d15}
	mov	r1, sp
	mov	r0, #1
	mov	r2, #180
	mov	r7, #4
	svc	#0
	add	sp, sp, #180
	bx	lr
	.ltorg

@ Multiply-accumulates whose operands the next instructions overwrite.
	.arm
	.type	vfp11, %function
vfp11:
	vldmia	r0, {s0-s15}
	fmacs	s0, s1, s2
	flds	s1, [r0, #64]
	fmacd	d2, d3, d4
	nop
	fldd	d3, [r0, #72]
	cmp	r0, #0
	fmacsne	s0, s5, s6
	fmuls	s5, s0, s1
	fmacseq	s0, s5, s6
	fadds	s6, s0, s1
	@ The assembler marks `bx` for old processors only.
	.arch	armv4t
	bx	lr
	.arch	armv7-a

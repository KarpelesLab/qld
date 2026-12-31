	.syntax unified
	.arch armv7-a
	.arm
	.section .text.start,"ax",%progbits
	.global _start
	.type _start, %function
_start:
	mov	r0, sp
	bic	sp, sp, #7
	bl	start_c
	udf	#0
	.size _start, .-_start

@ A tail branch cannot change state: each of these needs a veneer.
	.global	arm_jumps_to_thumb
	.type	arm_jumps_to_thumb, %function
arm_jumps_to_thumb:
	b	thumb_add3
	.size	arm_jumps_to_thumb, .-arm_jumps_to_thumb
	.type	arm_leaf, %function
	.global	arm_leaf
arm_leaf:
	add	r0, r0, #5
	bx	lr
	.size	arm_leaf, .-arm_leaf
	.global	arm_calls_far
	.type	arm_calls_far, %function
arm_calls_far:
	push	{r4, lr}
	bl	far_arm
	bl	far_thumb
	pop	{r4, pc}
	.size	arm_calls_far, .-arm_calls_far
	.global	arm_literals
	.type	arm_literals, %function
arm_literals:
#ifdef PIE
	ldr	r1, 2f
0:	add	r1, pc
#else
	ldr	r1, =word
#endif
	ldr	r0, [r1]
	movw	r2, #:lower16:(word - 1f - 8)
	movt	r2, #:upper16:(word - 1f - 8)
1:	add	r2, pc
	ldr	r2, [r2]
	eor	r0, r0, r2
	bx	lr
#ifdef PIE
2:	.word	word - 0b - 8
#endif
	.ltorg
	.size	arm_literals, .-arm_literals

	.thumb
	.global	thumb_jumps_to_arm
	.type	thumb_jumps_to_arm, %function
	.thumb_func
thumb_jumps_to_arm:
	b.w	arm_leaf
	.size	thumb_jumps_to_arm, .-thumb_jumps_to_arm
	.global	thumb_add3
	.type	thumb_add3, %function
	.thumb_func
thumb_add3:
	adds	r0, #3
	bx	lr
	.size	thumb_add3, .-thumb_add3
	.global	thumb_calls_far
	.type	thumb_calls_far, %function
	.thumb_func
thumb_calls_far:
	push	{r4, lr}
	bl	far_arm
	bl	far_thumb
	pop	{r4, pc}
	.size	thumb_calls_far, .-thumb_calls_far
	.weak	nowhere
	.global	thumb_calls_nowhere
	.type	thumb_calls_nowhere, %function
	.thumb_func
thumb_calls_nowhere:
	push	{r4, lr}
	bl	nowhere
	pop	{r4, pc}
	.size	thumb_calls_nowhere, .-thumb_calls_nowhere

	.section .far,"ax",%progbits
	.arm
	.global	far_arm
	.type	far_arm, %function
far_arm:
	add	r0, r0, #0x10
	b	near_from_far
	.size	far_arm, .-far_arm
	.thumb
	.global	far_thumb
	.type	far_thumb, %function
	.thumb_func
far_thumb:
	add.w	r0, r0, #0x100
	b.w	near_from_far
	.size	far_thumb, .-far_thumb

	.data
	.balign	4
	.global word, halves, bytes, table
word:	.word	0x01020304
table:	.word	word
	.word	thumb_add3
	.word	arm_leaf
	.word	word - .
	.word	bytes + 2
halves:	.hword	0x1122, 0x3344
	.global	absolute16, absolute8
absolute16: .hword ABS16
absolute8:  .byte ABS8
bytes:	.byte	1, 2, 3, 4, 5
	.global	ABS16, ABS8

	.section .note.GNU-stack,"",%progbits

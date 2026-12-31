@ Calls and jumps between A32 and Thumb, near and far, for processors from
@ ARMv4T on (`-DARCH=armv4t`). The exit status is 0 when each was taken.
	.syntax unified
	.arch	ARCH

	.macro	thumb_function name
	.global	\name
	.type	\name, %function
	.thumb
	.thumb_func
\name:
	.endm
	.macro	arm_function name
	.global	\name
	.type	\name, %function
	.arm
\name:
	.endm

	.weak	nowhere
	.text
	arm_function _start
	mov	r0, #0
	mov	r5, #1
	bl	thumb_1
	bl	arm_2
	bl	arm_jumps
	bl	thumb_calls
	bl	far_thumb
	bl	far_arm
	bl	nowhere
	cmp	r0, #0
	blne	nowhere
	subs	r0, r0, #0xff
	mov	r7, #1
	svc	#0
	arm_function arm_2
	add	r0, r0, #2
	bx	lr
	arm_function arm_jumps
	b	thumb_4
	.pool

	thumb_function thumb_1
	adds	r0, #1
	bx	lr
	thumb_function thumb_4
	adds	r0, #4
	bx	lr
	thumb_function thumb_calls
	push	{r4, lr}
	bl	arm_8
	bl	thumb_10
	bl	far_thumb
	bl	far_arm
	bl	nowhere
	pop	{r4}
	pop	{r1}
	bx	r1
	thumb_function thumb_10
	adds	r0, #0x10
	bx	lr
	.balign	4
	arm_function arm_8
	add	r0, r0, #8
	bx	lr

	.section .far,"ax",%progbits
	thumb_function far_thumb
	adds	r0, #0x20
	bx	lr
	.balign	4
	arm_function far_arm
	add	r0, r0, #0x50
	bx	lr

	.section .note.GNU-stack,"",%progbits

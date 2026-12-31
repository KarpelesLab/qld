@ Branches Cortex-A8 erratum 657417 concerns: 32-bit Thumb branches whose
@ halfwords are in two pages, to the first of them. Each page below is one
@ routine whose branch is in its last two bytes; the exit status is 0 when
@ all of them went where they should.
	.syntax unified
	.arch armv7-a

	.macro	thumb_function name
	.global	\name
	.type	\name, %function
	.thumb
	.thumb_func
\name:
	.endm

	.text
	.arm
	.global	_start
	.type	_start, %function
_start:
	mov	r0, #0
	bl	jump
	bl	call
	bl	call_arm
	bl	taken
	bl	not_taken
	bl	unrelocated
	bl	after_call
	bl	after_nothing
	sub	r0, r0, #0x7f
	sub	r0, r0, #0x100
	mov	r7, #1
	svc	#0

	.section .text.pages,"ax",%progbits
	.balign	4096
page_jump:
	thumb_function add_1
	adds	r0, #1
	bx	lr
	thumb_function jump
	b.w	1f
	.org	page_jump + 0xffa
1:	add.w	r1, r1, #0
	b.w	add_1

	.balign	4096
page_call:
	thumb_function add_2
	adds	r0, #2
	bx	lr
	thumb_function call
	b.w	1f
	.org	page_call + 0xffa
1:	push.w	{r4, lr}
	bl	add_2
	pop	{r4, pc}

	.balign	4096
page_call_arm:
	.arm
	.global	add_4
	.type	add_4, %function
add_4:	add	r0, r0, #4
	bx	lr
	thumb_function call_arm
	b.w	1f
	.org	page_call_arm + 0xffa
1:	push.w	{r4, lr}
	bl	add_4
	pop	{r4, pc}

	.balign	4096
page_condition:
	thumb_function add_8
	adds	r0, #8
	bx	lr
	thumb_function taken
	movs	r1, #1
	b.w	1f
	thumb_function not_taken
	movs	r1, #0
	b.w	1f
	.org	page_condition + 0xff8
1:	cmp	r1, #0
	add.w	r2, r2, #0
	bne.w	add_8
	adds	r0, #0x10
	bx	lr

	.balign	4096
page_unrelocated:
0:	adds	r0, #0x20
	bx	lr
	thumb_function unrelocated
	b.w	1f
	.org	page_unrelocated + 0xffa
1:	add.w	r1, r1, #0
	b.w	0b

	@ The instruction before the branch is one too: not concerned.
	.balign	4096
page_after_call:
	thumb_function add_20
	adds	r0, #0x20
	bx	lr
	thumb_function after_call
	push	{r4, lr}
	b.w	1f
	.org	page_after_call + 0xffa
1:	bl	add_20
	bl	add_20
	pop	{r4, pc}

	@ But a call that goes nowhere is a nop.
	.balign	4096
page_after_nothing:
	thumb_function add_100
	add.w	r0, r0, #0x100
	bx	lr
	thumb_function after_nothing
	push	{r4, lr}
	b.w	1f
	.weak	nowhere
	.org	page_after_nothing + 0xffa
1:	bl	nowhere
	bl	add_100
	pop	{r4, pc}

	.section .note.GNU-stack,"",%progbits

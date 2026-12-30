| Run under vamos by tests/hunk.rs `runs_under_vamos`: exits with 42.
| Every value goes through a relocation between hunks: code to data,
| data to data, data to code (in another object), and code to bss.
	.text
	.globl	_start
_start:
	movea.l	table, %a0
	move.l	(%a0), %d0
	movea.l	table+4, %a1
	jsr	(%a1)
	move.l	%d0, result
	clr.l	%d0
	move.l	result, %d0
	rts

	.data
table:
	.long	seven, add35
seven:
	.long	7

	.bss
result:
	.skip	4

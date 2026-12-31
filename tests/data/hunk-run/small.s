| Run under vamos by tests/hunk/small_data.rs `gnu_as_small_data`: exits
| with 42. GNU as has no base-relative relocation, so the displacements
| from `_LinkerDB` are computed at run time.
	.text
	.globl	_start
_start:
	move.l	%a4, -(%sp)
	lea	_LinkerDB, %a4
	move.l	#half, %d0
	sub.l	#_LinkerDB, %d0
	move.l	(0,%a4,%d0.l), %d1
	move.l	#sum, %d0
	sub.l	#_LinkerDB, %d0
	add.l	%d1, (0,%a4,%d0.l)
	add.l	%d1, sum
	move.l	(0,%a4,%d0.l), %d0
	movea.l	(%sp)+, %a4
	rts

	.section .sbss, "aw", @nobits
sum:
	.skip	4

	.section .sdata, "aw"
half:
	.long	21

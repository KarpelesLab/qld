| The function `main.s` reaches through a pointer in its data hunk.
	.text
	.globl	add35
add35:
	add.l	#35, %d0
	rts

/* A freestanding program that checks itself: its exit status is 0 or the
   number of the first check that failed. */
typedef unsigned int u32;
typedef unsigned short u16;
typedef unsigned char u8;
#define HIDDEN __attribute__((visibility("hidden")))
#define NOINLINE __attribute__((noinline, noclone))

static NOINLINE long sys(long n, long a, long b, long c) {
	register long r0 __asm__("r0") = a, r1 __asm__("r1") = b, r2 __asm__("r2") = c;
#ifdef __thumb__
	__asm__ volatile("push {r7}\n\tmov r7, %3\n\tsvc 0\n\tpop {r7}"
		: "+r"(r0) : "r"(r1), "r"(r2), "r"(n) : "memory");
#else
	__asm__ volatile("push {r7}\n\tmov r7, %3\n\tsvc 0\n\tpop {r7}"
		: "+r"(r0) : "r"(r1), "r"(r2), "r"(n) : "memory");
#endif
	return r0;
}
static void __attribute__((noreturn)) quit(int status) {
	for (;;) sys(1, status, 0, 0);
}
static int checks;
static void check(int ok) { checks++; if (!ok) quit(checks); }

extern u32 word, table[5];
extern u16 halves[2], absolute16;
extern u8 bytes[5], absolute8;
int arm_jumps_to_thumb(int), thumb_jumps_to_arm(int), arm_leaf(int), thumb_add3(int);
int arm_calls_far(int), thumb_calls_far(int), arm_literals(void);
int thumb_calls_nowhere(int);
NOINLINE int near_from_far(int x) { return x + 0x1000; }

__thread int tls_data = 0x0a0b0c0d;
__thread u8 tls_bytes[3] = { 7, 8, 9 };
__thread int tls_bss;
static __thread int tls_local = 41;
#define MODEL(m) __attribute__((tls_model(m)))
extern __thread int tls_ie MODEL("initial-exec");
__thread int tls_ie = 0x55667788;
#ifdef DYNAMIC_TLS
extern __thread int tls_gd MODEL("global-dynamic");
__thread int tls_gd = 0x01234567;
static __thread int tls_ld MODEL("local-dynamic") = 0x89abcde;
struct tls_index { u32 module, offset; };
static char *tls_block;
HIDDEN void *__tls_get_addr(struct tls_index *i) {
	if (i->module != 1) quit(200);
	return tls_block + i->offset;
}
#endif

static int order[4], filled;
static void __attribute__((constructor(101))) first(void) { order[filled++] = 1; }
static void __attribute__((constructor(102))) second(void) { order[filled++] = 2; }
static void __attribute__((constructor)) last(void) { order[filled++] = 3; }
extern void (*const __init_array_start[])(void) HIDDEN;
extern void (*const __init_array_end[])(void) HIDDEN;

static int chosen(int x) { return x * 3; }
static void *resolve(void) { return chosen; }
int picked(int) __attribute__((ifunc("resolve")));
int (*picked_pointer)(int) = picked;

struct rel { u32 offset, info; };
#ifndef PIE
extern const struct rel __rel_iplt_start[] HIDDEN, __rel_iplt_end[] HIDDEN;
#endif
struct phdr { u32 type, offset, vaddr, paddr, filesz, memsz, flags, align; };
extern const u32 _DYNAMIC[] HIDDEN;
extern const char __ehdr_start[] HIDDEN;

static void inline __attribute__((always_inline)) relocate(const struct rel *r, u32 size, u32 base) {
	for (; size >= sizeof *r; size -= sizeof *r, r++) {
		u32 *at = (u32 *)(base + r->offset);
		switch (r->info & 0xff) {
		case 23: *at += base; break;	/* R_ARM_RELATIVE */
		case 160: *at = ((u32 (*)(void))(base + *at))(); break; /* R_ARM_IRELATIVE */
		default: quit(201);
		}
	}
}

static u8 tls_area[256] __attribute__((aligned(16)));

static NOINLINE int pick(int which) {
	switch (which) {
	case 0: return 10; case 1: return 23; case 2: return 5; case 3: return 77;
	case 4: return 6; case 5: return 91; case 6: return 13; default: return 0;
	}
}
static const char *const names[] = { "zero", "one", "two" };

static NOINLINE void run(void) {
	/* 1: data relocations */
	check(word == 0x01020304);
	check(*(u8 *)&word == (__BYTE_ORDER__ == __ORDER_BIG_ENDIAN__ ? 1 : 4));
	check(table[0] == (u32)&word);
	check(((int (*)(int))table[1])(1) == 4);
	check(((int (*)(int))table[2])(1) == 6);
	check((u32)&table[3] + table[3] == (u32)&word);
	check(table[4] == (u32)&bytes[2] && bytes[2] == 3);
	check(halves[0] == 0x1122 && halves[1] == 0x3344);
	check(absolute16 == 0xabcd && absolute8 == 0x7f);
	check(arm_literals() == 0);
	/* 11: calls, veneers */
	check(arm_jumps_to_thumb(1) == 4);
	check(thumb_jumps_to_arm(1) == 6);
	check(arm_calls_far(1) == 0x2111);
	check(thumb_calls_far(1) == 0x2111);
	thumb_calls_nowhere(0);
	check(picked(7) == 21);
	check(picked_pointer(5) == 15);
	/* 17: jump tables and strings */
	check(pick(3) == 77 && pick(5) == 91 && pick(6) == 13);
	check(names[pick(0) - 9][0] == 'o' && names[2][2] == 'o');
	/* 19: constructors */
	check(filled == 3 && order[0] == 1 && order[1] == 2 && order[2] == 3);
	/* 20: thread-local storage */
	check(tls_data == 0x0a0b0c0d && tls_local == 41 && tls_bss == 0);
	check(tls_bytes[0] == 7 && tls_bytes[2] == 9);
	check(tls_ie == 0x55667788);
	tls_bss = tls_local + 1;
	check(tls_bss == 42);
#ifdef DYNAMIC_TLS
	check(tls_gd == 0x01234567);
	check(tls_ld == 0x89abcde);
#endif
}

__attribute__((used)) HIDDEN void start_c(u32 *sp) {
	u32 base = (u32)__ehdr_start;
#ifdef PIE
	u32 rel = 0, size = 0, plt = 0, plt_size = 0;
	const u32 *d;
	for (d = _DYNAMIC; d[0]; d += 2) {
		if (d[0] == 17) rel = d[1];
		else if (d[0] == 18) size = d[1];
		else if (d[0] == 23) plt = d[1];
		else if (d[0] == 2) plt_size = d[1];
	}
	relocate((const struct rel *)(base + rel), size, base);
	relocate((const struct rel *)(base + plt), plt_size, base);
#else
	relocate(__rel_iplt_start, (u32)__rel_iplt_end - (u32)__rel_iplt_start, 0);
	base = 0;
#endif
	u32 *aux = sp + 1 + *sp + 1;
	while (*aux++) ;
	const struct phdr *ph = 0;
	u32 count = 0;
	for (; aux[0]; aux += 2) {
		if (aux[0] == 3) ph = (const struct phdr *)aux[1];
		else if (aux[0] == 5) count = aux[1];
	}
	for (; count; count--, ph++) {
		if (ph->type != 7) continue;
		u32 lead = (8 + ph->align - 1) & -ph->align;
		volatile u8 *to = tls_area + lead;
		const u8 *from = (const u8 *)(base + ph->vaddr);
		for (u32 i = 0; i < ph->filesz; i++) to[i] = from[i];
#ifdef DYNAMIC_TLS
		tls_block = (char *)to;
#endif
		sys(0x0f0005, (long)tls_area, 0, 0);
	}
	for (void (*const *f)(void) = __init_array_start; f < __init_array_end; f++) (*f)();
	run();
	static const char done[] = "all checks passed\n";
	sys(4, 1, (long)done, sizeof done - 1);
	quit(0);
}

// The load config directory of the native half of an ARM64X image. The
// linker fills in its pointer to the CHPE metadata of the other half
// (arm64ec-crt.s), and where the dynamic relocations are.
        .section .rdata,"dr"
        .p2align 3, 0
        .globl  _load_config_used
_load_config_used:
        .word   0x140
        .fill   0x13c, 1, 0

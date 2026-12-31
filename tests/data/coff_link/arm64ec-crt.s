// What an ARM64EC program needs from its C runtime: the load config
// directory with the CHPE metadata the loader reads, the pointers to the
// emulator's helpers it fills in, and the checker import thunks call.

        .section .00cfg,"dr"
        .p2align 4, 0
        .globl  __os_arm64x_dispatch_call_no_redirect
__os_arm64x_dispatch_call_no_redirect:
        .xword  0
        .globl  __os_arm64x_dispatch_ret
__os_arm64x_dispatch_ret:
        .xword  0
        .globl  __os_arm64x_check_icall
__os_arm64x_check_icall:
        .xword  0
        .globl  __os_arm64x_check_call
__os_arm64x_check_call:
        .xword  0
        .globl  __os_arm64x_check_icall_cfg
__os_arm64x_check_icall_cfg:
        .xword  0
get_x64_information:
        .xword  0
set_x64_information:
        .xword  0
dispatch_fptr:
        .xword  0
helpers:
        .fill   6, 8, 0

        .section .rdata,"dr"
        .p2align 3, 0
        .globl  _load_config_used
_load_config_used:
        .word   0x140
        .fill   0xc4, 1, 0
        .xword  __chpe_metadata         // at 0xc8
        .fill   0x70, 1, 0

        .p2align 3, 0
        .globl  __chpe_metadata
__chpe_metadata:
        .word   1                       // Version
        .rva    __hybrid_code_map
        .word   __hybrid_code_map_count
        .rva    __x64_code_ranges_to_entry_points
        .rva    __arm64x_redirection_metadata
        .rva    __os_arm64x_dispatch_call_no_redirect
        .rva    __os_arm64x_dispatch_ret
        .rva    __os_arm64x_check_call
        .rva    __os_arm64x_check_icall
        .rva    __os_arm64x_check_icall_cfg
        .rva    __arm64x_native_entrypoint
        .rva    __hybrid_auxiliary_iat
        .word   __x64_code_ranges_to_entry_points_count
        .word   __arm64x_redirection_metadata_count
        .rva    get_x64_information
        .rva    set_x64_information
        .rva    __arm64x_extra_rfe_table
        .word   __arm64x_extra_rfe_table_size
        .rva    dispatch_fptr
        .rva    __hybrid_auxiliary_iat_copy
        .rva    __hybrid_auxiliary_delayload_iat
        .rva    __hybrid_auxiliary_delayload_iat_copy
        .word   __hybrid_image_info_bitfield
        .rva    helpers
        .rva    helpers + 8
        .rva    helpers + 16
        .rva    helpers + 24
        .rva    helpers + 32
        .rva    helpers + 40

// Import thunks come here with the function in x11 and its exit thunk in
// x10; the checker leaves in x11 what to call.
        .text
        .p2align 2
        .globl  __icall_helper_arm64ec
        .def    __icall_helper_arm64ec
        .type   32
        .scl    2
        .endef
        .seh_proc __icall_helper_arm64ec
__icall_helper_arm64ec:
        stp     x29, x30, [sp, #-16]!
        .seh_save_fplr_x 16
        mov     x29, sp
        .seh_set_fp
        .seh_endprologue
        adrp    x16, __os_arm64x_check_icall
        ldr     x16, [x16, :lo12:__os_arm64x_check_icall]
        blr     x16
        .seh_startepilogue
        ldp     x29, x30, [sp], #16
        .seh_save_fplr_x 16
        .seh_endepilogue
        br      x11
        .seh_endproc

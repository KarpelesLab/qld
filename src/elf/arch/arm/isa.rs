//! What the processor an Arm output is for can execute, from its merged
//! build attributes ([`super::attributes`]).
//!
//! GNU ld decides from the same tags whether a branch may change state on
//! its own, how far a Thumb `bl` reaches and which instructions its stubs
//! may use, and qld follows it. An output without `Tag_CPU_arch` is taken
//! to be ARMv7-A, which is what qld's Arm backend targets by default.

#![deny(clippy::arithmetic_side_effects)]

use crate::arch::arm::ThunkForm;
use crate::args::ArmOptions;

/// `Tag_CPU_arch` values, as far as they are told apart here.
pub(super) mod arch {
    /// ARMv4T.
    pub const V4T: u64 = 2;
    /// ARMv6T2.
    pub const V6T2: u64 = 8;
    /// ARMv6K.
    pub const V6K: u64 = 9;
    /// ARMv7.
    pub const V7: u64 = 10;
    /// ARMv6-M.
    pub const V6_M: u64 = 11;
    /// ARMv6S-M.
    pub const V6S_M: u64 = 12;
    /// ARMv7E-M.
    pub const V7E_M: u64 = 13;
    /// ARMv8-M baseline.
    pub const V8M_BASE: u64 = 16;
    /// ARMv8-M mainline.
    pub const V8M_MAIN: u64 = 17;
    /// ARMv8.1-M mainline.
    pub const V8_1M_MAIN: u64 = 21;
}

/// The instructions the linker may use.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct Isa {
    /// `bl` and `blx <label>` may replace each other, so that a call
    /// changes state without a thunk (ARMv5T and later; ARMv6T2 and later
    /// under `--fix-arm1176`).
    pub blx: bool,
    /// `movw` and `movt`.
    pub movw: bool,
    /// A Thumb `bl` reaches 16 MiB rather than 4 MiB.
    pub long_bl: bool,
    /// There is no A32.
    pub thumb_only: bool,
    /// A32 has a `nop` of its own (GNU ld's `arch_has_arm_nop`).
    pub arm_nop: bool,
    /// Work around Cortex-A8 erratum 657417 ([`super::cortex_a8`]).
    pub fix_cortex_a8: bool,
}

impl Default for Isa {
    fn default() -> Self {
        Self {
            blx: true,
            movw: true,
            long_bl: true,
            thumb_only: false,
            arm_nop: true,
            fix_cortex_a8: false,
        }
    }
}

impl Isa {
    /// The instructions of an output whose merged `Tag_CPU_arch` is
    /// `cpu_arch` (`None` when no input has one) and whose
    /// `Tag_CPU_arch_profile` is `profile`.
    #[must_use]
    pub fn new(cpu_arch: Option<u64>, profile: u64, options: &ArmOptions) -> Self {
        let Some(cpu) = cpu_arch else {
            return Self {
                fix_cortex_a8: options.fix_cortex_a8 == Some(true),
                ..Self::default()
            };
        };
        let thumb_only = if profile == 0 {
            matches!(
                cpu,
                arch::V6_M
                    | arch::V6S_M
                    | arch::V7E_M
                    | arch::V8M_BASE
                    | arch::V8M_MAIN
                    | arch::V8_1M_MAIN
            )
        } else {
            profile == u64::from(b'M')
        };
        let blx = options.use_blx
            || if options.fix_arm1176 {
                cpu == arch::V6T2 || cpu > arch::V6K
            } else {
                cpu > arch::V4T
            };
        let long_bl = cpu == arch::V6T2 || cpu >= arch::V7;
        Self {
            blx,
            movw: long_bl && !matches!(cpu, arch::V6_M | arch::V6S_M),
            long_bl,
            thumb_only,
            arm_nop: cpu == arch::V6T2 || cpu >= arch::V6K,
            // The default is for processors that may be a Cortex-A8.
            fix_cortex_a8: options
                .fix_cortex_a8
                .unwrap_or(cpu == arch::V7 && (profile == 0 || profile == u64::from(b'A'))),
        }
    }

    /// What thunks are made of.
    #[must_use]
    pub fn thunk_form(self) -> ThunkForm {
        if self.movw {
            ThunkForm::MovwMovt
        } else if self.thumb_only {
            ThunkForm::ThumbLiteral
        } else {
            ThunkForm::Literal
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn the_architecture_decides_what_is_used() {
        let options = ArmOptions::default();
        let of = |cpu, profile: u8| Isa::new(Some(cpu), u64::from(profile), &options);
        // ARMv4T, and ARMv5T to ARMv6K because of the ARM1176.
        for cpu in [2, 3, 4, 5, 6, 7, 9] {
            let isa = of(cpu, 0);
            assert!(!isa.blx && !isa.movw && !isa.long_bl, "{cpu}");
            assert_eq!(isa.thunk_form(), ThunkForm::Literal);
        }
        let v7 = of(10, b'A');
        assert!(v7.blx && v7.movw && v7.long_bl && v7.fix_cortex_a8);
        assert!(!of(10, b'R').fix_cortex_a8);
        assert!(of(10, b'M').thumb_only);
        assert_eq!(of(11, 0).thunk_form(), ThunkForm::ThumbLiteral);
        assert_eq!(of(16, 0).thunk_form(), ThunkForm::MovwMovt);
        assert_eq!(Isa::new(None, 0, &options), Isa::default());
    }

    #[test]
    fn options_override_the_architecture() {
        let mut options = ArmOptions {
            fix_arm1176: false,
            ..ArmOptions::default()
        };
        assert!(Isa::new(Some(4), 0, &options).blx);
        assert!(!Isa::new(Some(2), 0, &options).blx);
        options.use_blx = true;
        assert!(Isa::new(Some(2), 0, &options).blx);
        options.fix_cortex_a8 = Some(false);
        assert!(!Isa::new(Some(10), 0, &options).fix_cortex_a8);
        options.fix_cortex_a8 = Some(true);
        assert!(Isa::new(Some(14), 0, &options).fix_cortex_a8);
        assert!(Isa::new(None, 0, &options).fix_cortex_a8);
    }
}

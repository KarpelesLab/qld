//! Whether a variable's location makes it an entry of `.debug_names`: DWARF
//! 5 section 6.1.1.1 indexes variables whose `DW_AT_location` "includes a
//! `DW_OP_addr` or `DW_OP_form_tls_address` operator", in a plain
//! expression or in any expression of a location list.
//!
//! `DW_OP_addrx` is the same address through `.debug_addr`. Compilers also
//! use it for the *value* of a local pointer (`DW_OP_addrx` followed by
//! `DW_OP_stack_value`), which is no static location and does not count.

use crate::debug::gdb_index::input::{Parsed, Reader};

const DW_OP_ADDR: u8 = 0x03;
const DW_OP_FORM_TLS_ADDRESS: u8 = 0x9b;
const DW_OP_STACK_VALUE: u8 = 0x9f;
const DW_OP_ADDRX: u8 = 0xa1;
const DW_OP_GNU_PUSH_TLS_ADDRESS: u8 = 0xe0;
const DW_OP_GNU_ADDR_INDEX: u8 = 0xfb;

// Location list entries (DWARF 5).
const DW_LLE_END_OF_LIST: u8 = 0x00;
const DW_LLE_BASE_ADDRESSX: u8 = 0x01;
const DW_LLE_STARTX_ENDX: u8 = 0x02;
const DW_LLE_STARTX_LENGTH: u8 = 0x03;
const DW_LLE_OFFSET_PAIR: u8 = 0x04;
const DW_LLE_DEFAULT_LOCATION: u8 = 0x05;
const DW_LLE_BASE_ADDRESS: u8 = 0x06;
const DW_LLE_START_END: u8 = 0x07;
const DW_LLE_START_LENGTH: u8 = 0x08;
const DW_LLE_GNU_VIEW_PAIR: u8 = 0x09;

/// The sizes an expression's operands depend on.
#[derive(Clone, Copy, Debug)]
pub(crate) struct Sizes {
    /// Size of an address.
    pub address: usize,
    /// Size of an offset into a debug section.
    pub offset: usize,
}

/// Whether the expression in `r` (to its end) gives a static address. An
/// operator that is not known ends the expression.
pub(crate) fn is_static(mut r: Reader<'_>, sizes: Sizes) -> bool {
    let mut indexed = false;
    let mut value = false;
    while !r.is_empty() {
        let Ok(op) = r.u8() else { break };
        match op {
            DW_OP_ADDR | DW_OP_FORM_TLS_ADDRESS | DW_OP_GNU_PUSH_TLS_ADDRESS => return true,
            DW_OP_ADDRX | DW_OP_GNU_ADDR_INDEX => indexed = true,
            DW_OP_STACK_VALUE => value = true,
            _ => {}
        }
        if !matches!(skip_operands(&mut r, op, sizes), Ok(true)) {
            break;
        }
    }
    indexed && !value
}

/// Skips the operands of `op`; `false` if it is not known.
fn skip_operands(r: &mut Reader<'_>, op: u8, sizes: Sizes) -> Parsed<bool> {
    match op {
        // deref; dup, drop, over; swap to shra (but plus_uconst), xor;
        // comparisons; literals and registers; nop,
        // push_object_address; form_tls_address, call_frame_cfa;
        // stack_value; GNU push_tls_address and uninit.
        0x06
        | 0x12..=0x14
        | 0x16..=0x22
        | 0x24..=0x27
        | 0x29..=0x2e
        | 0x30..=0x6f
        | 0x96
        | 0x97
        | 0x9b
        | 0x9c
        | 0x9f
        | 0xe0
        | 0xf0 => {}
        // const1u, const1s, pick, deref_size, xderef_size.
        0x08 | 0x09 | 0x15 | 0x94 | 0x95 => r.skip(1)?,
        // const2*, bra, skip, call2.
        0x0a | 0x0b | 0x28 | 0x2f | 0x98 => r.skip(2)?,
        // const4*, call4, GNU parameter_ref.
        0x0c | 0x0d | 0x99 | 0xfa => r.skip(4)?,
        0x0e | 0x0f => r.skip(8)?,
        0x03 => r.skip(sizes.address as u64)?,
        // One LEB128 (signedness does not change its length): constu,
        // consts, plus_uconst, breg*, regx, fbreg, piece, addrx, constx,
        // convert, reinterpret, and the GNU ones.
        0x10
        | 0x11
        | 0x23
        | 0x70..=0x91
        | 0x93
        | 0xa1
        | 0xa2
        | 0xa8
        | 0xa9
        | 0xf7
        | 0xf9
        | 0xfb
        | 0xfc => {
            r.uleb()?;
        }
        // The block of an entry value is an expression: walk into it.
        0xa3 | 0xf3 => {
            r.uleb()?;
        }
        // bregx, bit_piece, regval_type.
        0x92 | 0x9d | 0xa5 | 0xf5 => {
            r.uleb()?;
            r.uleb()?;
        }
        // call_ref, GNU variable_value.
        0x9a | 0xfd => r.skip(sizes.offset as u64)?,
        // implicit_value.
        0x9e => {
            let len = r.uleb()?;
            r.skip(len)?;
        }
        // implicit_pointer.
        0xa0 | 0xf2 => {
            r.skip(sizes.offset as u64)?;
            r.uleb()?;
        }
        // const_type.
        0xa4 | 0xf4 => {
            r.uleb()?;
            let len = r.u8()?;
            r.skip(u64::from(len))?;
        }
        // deref_type, xderef_type.
        0xa6 | 0xa7 | 0xf6 => {
            r.skip(1)?;
            r.uleb()?;
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// Whether an expression of the DWARF 5 location list at `r` is static.
/// `budget` bounds the entries read, over all the lists of a unit.
pub(crate) fn list_is_static(r: &mut Reader<'_>, sizes: Sizes, budget: &mut usize) -> Parsed<bool> {
    while let Some(left) = budget.checked_sub(1) {
        *budget = left;
        let len = match r.u8()? {
            DW_LLE_BASE_ADDRESSX => {
                r.uleb()?;
                continue;
            }
            DW_LLE_BASE_ADDRESS => {
                r.skip(sizes.address as u64)?;
                continue;
            }
            DW_LLE_GNU_VIEW_PAIR => {
                r.uleb()?;
                r.uleb()?;
                continue;
            }
            DW_LLE_STARTX_ENDX | DW_LLE_STARTX_LENGTH | DW_LLE_OFFSET_PAIR => {
                r.uleb()?;
                r.uleb()?;
                r.uleb()?
            }
            DW_LLE_DEFAULT_LOCATION => r.uleb()?,
            DW_LLE_START_END => {
                r.skip(sizes.address as u64)?;
                r.skip(sizes.address as u64)?;
                r.uleb()?
            }
            DW_LLE_START_LENGTH => {
                r.skip(sizes.address as u64)?;
                r.uleb()?;
                r.uleb()?
            }
            DW_LLE_END_OF_LIST => return Ok(false),
            _ => return Err(r.error("location list entry (unknown)")),
        };
        let len = usize::try_from(len).map_err(|_| r.error("location length"))?;
        let expression = r.bytes(len)?;
        if is_static(r.like(expression, 0), sizes) {
            return Ok(true);
        }
    }
    Ok(false)
}

#[cfg(test)]
mod tests {
    use super::*;

    const SIZES: Sizes = Sizes {
        address: 8,
        offset: 4,
    };

    fn stat(bytes: &[u8]) -> bool {
        is_static(Reader::at(bytes, 0, false), SIZES)
    }

    #[test]
    fn expressions() {
        // DW_OP_addr 0.
        assert!(stat(&[3, 0, 0, 0, 0, 0, 0, 0, 0]));
        // DW_OP_const8u 0; DW_OP_form_tls_address (or the GNU operator).
        assert!(stat(&[0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0x9b]));
        assert!(stat(&[0x0e, 0, 0, 0, 0, 0, 0, 0, 0, 0xe0]));
        // DW_OP_const8u 3 alone; an operand that looks like DW_OP_addr.
        assert!(!stat(&[0x0e, 3, 3, 3, 3, 3, 3, 3, 3]));
        assert!(!stat(&[0x91, 3]));
        // DW_OP_addrx 0, and as a value.
        assert!(stat(&[0xa1, 0]));
        assert!(!stat(&[0xa1, 0, 0x9f]));
        // Nothing, an unknown operator, a truncated one.
        assert!(!stat(&[]));
        assert!(!stat(&[0xff, 3]));
        assert!(!stat(&[0x9e, 0x7f]));
    }

    #[test]
    fn lists() {
        let read = |bytes: &[u8]| {
            list_is_static(&mut Reader::at(bytes, 0, false), SIZES, &mut 100).map_err(|e| e.what)
        };
        // offset_pair 0 1: DW_OP_reg0; then the end.
        assert_eq!(read(&[4, 0, 1, 1, 0x50, 0]), Ok(false));
        // The second expression counts too.
        let mut two = vec![4, 0, 1, 1, 0x50, 5, 9, 3];
        two.extend([0; 9]);
        assert_eq!(read(&two), Ok(true));
        assert!(read(&[4, 0, 1]).is_err());
        assert!(read(&[0x55]).is_err());
        assert_eq!(
            list_is_static(&mut Reader::at(&[1, 0, 1, 0], 0, false), SIZES, &mut 1)
                .map_err(|e| e.what),
            Ok(false)
        );
    }
}

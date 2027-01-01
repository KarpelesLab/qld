//! AArch64 build attributes and their GNU property equivalents.
//!
//! Unlike Arm32, an AArch64 subsection begins with a vendor name followed
//! by the mandatory/optional and encoding bytes. In aeabi_feature_and_bits,
//! tags 0, 1 and 2 correspond to the BTI, PAC and GCS bits of FEATURE_1_AND.
//! A partial link must keep the same feature intersection as a final link.

#![deny(clippy::arithmetic_side_effects)]

use std::collections::BTreeSet;

use crate::args::{FeatureMark, LinkOptions};
use crate::elf::inputs::ElfInput;
use crate::elf::read::consts::{
    GNU_PROPERTY_AARCH64_FEATURE_1_BTI as BTI, GNU_PROPERTY_AARCH64_FEATURE_1_GCS as GCS,
    GNU_PROPERTY_AARCH64_FEATURE_1_PAC as PAC,
};
use crate::elf::read::{ElfFormat, GnuProperties};
use crate::elf::synth;
use crate::error::{Error, Result};

const FEATURES: &[u8] = b"aeabi_feature_and_bits\0\x01\0";
const KNOWN: u32 = BTI | PAC | GCS;

/// Only allocated for objects with an attributes section.
#[derive(Default, Debug)]
pub(crate) struct Input {
    features: Option<u32>,
    other: Vec<Vec<u8>>,
}

fn uleb(data: &mut &[u8]) -> Option<u64> {
    let mut value = 0;
    for shift in (0..64).step_by(7) {
        let (&byte, rest) = data.split_first()?;
        *data = rest;
        if shift == 63 && byte > 1 {
            return None;
        }
        value |= u64::from(byte & 127) << shift;
        if byte < 128 {
            return Some(value);
        }
    }
    None
}

impl Input {
    pub(crate) fn parse(&mut self, data: &[u8]) -> std::result::Result<(), &'static str> {
        if data.is_empty() {
            return Ok(());
        }
        let mut data = data
            .strip_prefix(b"A")
            .ok_or("AArch64 attributes version")?;
        while !data.is_empty() {
            let size = data
                .first_chunk()
                .ok_or("truncated AArch64 attributes length")?;
            let (part, rest) = data
                .split_at_checked(u32::from_le_bytes(*size) as usize)
                .ok_or("AArch64 attributes subsection extends past section")?;
            let payload = part.get(4..).ok_or("invalid AArch64 attributes length")?;
            data = rest;
            let Some(mut fields) = payload.strip_prefix(FEATURES) else {
                let end = payload
                    .iter()
                    .position(|&b| b == 0)
                    .ok_or("unterminated AArch64 attributes vendor")?;
                match payload.get(end.saturating_add(1)..) {
                    Some([1, 0 | 1, ..]) => self.other.push(part.to_vec()),
                    Some([0, _, ..]) => {
                        return Err("unrecognized mandatory AArch64 attributes subsection");
                    }
                    _ => return Err("invalid AArch64 attributes header"),
                }
                continue;
            };
            // BuildAttr64 assigns tags 0..32 to the corresponding property
            // bits. Omitted public tags have value zero. Unknown optional
            // tags beyond the property word can be skipped.
            let mut bits = 0u32;
            let mut seen = 0u32;
            while !fields.is_empty() {
                let tag = uleb(&mut fields).ok_or("invalid AArch64 feature tag")?;
                let value = uleb(&mut fields).ok_or("invalid AArch64 feature value")?;
                if tag < 32 {
                    if value > 1 {
                        return Err("AArch64 feature attribute is not a boolean");
                    }
                    let mask = 1u32 << tag;
                    if seen & mask != 0 {
                        return Err("duplicate AArch64 feature attribute");
                    }
                    seen |= mask;
                    bits |= (value as u32) << tag;
                }
            }
            self.features = Some(self.features.map_or(bits, |old| old & bits));
        }
        Ok(())
    }

    /// Both representations participate in PLT planning and diagnostics.
    /// For conflicting declarations of a feature, use their intersection.
    pub(crate) fn apply(&self, props: &mut Option<GnuProperties>) {
        if let Some(bits) = self.features {
            let word = &mut props.get_or_insert_default().aarch64_feature_1_and;
            *word = Some(word.map_or(bits, |old| old & bits));
        }
    }
}

pub(crate) fn plan<F: ElfFormat>(
    files: &[ElfInput<'_, F>],
    options: &LinkOptions,
) -> Result<Option<Vec<u8>>> {
    if super::Arch::of_files(files) != Some(super::Arch::AArch64) {
        return Ok(None);
    }
    let mut mask = 0;

    let mut others = BTreeSet::new();
    for file in files {
        let Some(obj) = &file.object else { continue };
        if synth::is_package_note(file) {
            continue;
        }
        if let Some(features) = obj.properties.and_then(|p| p.aarch64_feature_1_and) {
            mask |= KNOWN | features;
        }
        if let Some(attrs) = &obj.aarch64_attributes {
            others.extend(attrs.other.iter().map(Vec::as_slice));
        }
    }
    if options.aarch64.force_bti {
        mask |= BTI;
    }
    if options.aarch64.gcs != FeatureMark::Implicit {
        mask |= GCS;
    }
    if mask == 0 && others.is_empty() {
        return Ok(None);
    }

    let mut out = vec![b'A'];
    if mask != 0 {
        let bits = synth::aarch64_features(synth::input_features(files), options);
        out.extend([0; 4]);
        out.extend(FEATURES);
        for tag in 0..32 {
            if mask & (1 << tag) != 0 {
                out.extend([tag, ((bits >> tag) & 1) as u8]);
            }
        }
        let size = u32::try_from(out.len().saturating_sub(1))
            .map_err(|_| Error::Limit("AArch64 attributes size".into()))?;
        if let Some(slot) = out.get_mut(1..5) {
            slot.copy_from_slice(&size.to_le_bytes());
        }
    }
    for part in others {
        out.extend(part);
    }
    Ok(Some(out))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn section(header: &[u8], fields: &[u8]) -> Vec<u8> {
        let size =
            u32::try_from(header.len().saturating_add(fields.len()).saturating_add(4)).unwrap();
        [b"A", size.to_le_bytes().as_slice(), header, fields].concat()
    }

    #[test]
    fn feature_word_and_defaults() {
        let mut input = Input::default();
        input
            .parse(&section(FEATURES, &[0, 1, 1, 0, 31, 1, 0x80, 1, 0xff, 1]))
            .unwrap();
        let mut properties = None;
        input.apply(&mut properties);
        assert_eq!(
            properties.unwrap().aarch64_feature_1_and,
            Some(BTI | (1 << 31))
        );
        let mut properties = Some(GnuProperties {
            aarch64_feature_1_and: Some(BTI | PAC | GCS),
            ..GnuProperties::default()
        });
        input.apply(&mut properties);
        assert_eq!(properties.unwrap().aarch64_feature_1_and, Some(BTI));
    }

    #[test]
    fn framed_vendor_subsections() {
        let mut input = Input::default();
        let mut data = section(b"vendor\0\x01\x01", b"\x01str\0");
        let expected = data[1..].to_vec();
        data.extend_from_slice(&section(FEATURES, &[2, 1])[1..]);
        input.parse(&data).unwrap();
        assert_eq!(input.other, [expected]);
        assert_eq!(input.features, Some(GCS));
    }

    #[test]
    fn malformed_sections() {
        for bad in [
            b"B".to_vec(),
            b"A\0".to_vec(),
            b"A\0\0\0\0".to_vec(),
            b"A\x05\0\0\0".to_vec(),
            section(b"vendor", &[]),
            section(b"vendor\0", &[]),
            section(b"vendor\0\0\0", &[]),
            section(FEATURES, &[0x80; 12]),
            section(FEATURES, &[2, 0x80]),
            section(FEATURES, &[0, 1, 0, 0]),
            section(FEATURES, &[1, 2]),
        ] {
            assert!(Input::default().parse(&bad).is_err(), "{bad:?}");
        }
    }
}

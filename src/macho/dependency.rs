//! The ld64 binary dependency file. Each record is a tag followed by a
//! NUL-terminated byte string. A missing search candidate is a dependency
//! too, since creating it can change the library selected on the next link.

use std::collections::BTreeSet;
use std::path::{Path, PathBuf};
use std::sync::{Arc, Mutex};

use crate::args::LinkOptions;
use crate::error::{Error, Result};
use crate::input::FileTable;

#[derive(Debug, Default)]
struct Records {
    inputs: BTreeSet<PathBuf>,
    missing: BTreeSet<PathBuf>,
}

/// One set per link, shared by all architectures and resolution attempts.
/// Storage is only needed for `-dependency_info` or a link report.
#[derive(Clone, Debug, Default)]
pub(super) struct Dependencies(Option<Arc<Mutex<Records>>>);

impl Dependencies {
    pub(super) fn new(options: &LinkOptions) -> Self {
        Self(
            (options.darwin.dependency_info.is_some() || options.report.is_some())
                .then(Arc::default),
        )
    }

    pub(super) fn probe(&self, path: &Path, found: bool) {
        if let Some(records) = &self.0 {
            let mut records = records.lock().unwrap_or_else(|e| e.into_inner());
            if found {
                records.inputs.insert(path.to_owned());
            } else {
                records.missing.insert(path.to_owned());
            }
        }
    }

    pub(super) fn inputs(&self, table: &FileTable) {
        if let Some(records) = &self.0 {
            let mut records = records.lock().unwrap_or_else(|e| e.into_inner());
            for (_, file) in table.iter() {
                if file.is_dependency() {
                    records.inputs.insert(file.path().to_owned());
                }
            }
        }
    }

    pub(super) fn write(&self, options: &LinkOptions) -> Result<()> {
        let Some(records) = &self.0 else {
            return Ok(());
        };
        let records = records.lock().unwrap_or_else(|e| e.into_inner());
        if let Some(report) = &options.report {
            report.dependencies(
                records.inputs.iter().cloned().collect(),
                records
                    .missing
                    .difference(&records.inputs)
                    .cloned()
                    .collect(),
            );
        }
        let Some(path) = &options.darwin.dependency_info else {
            return Ok(());
        };
        let mut bytes = Vec::new();
        let mut record = |tag, text: &[u8]| {
            bytes.push(tag);
            bytes.extend_from_slice(text);
            bytes.push(0);
        };
        record(0, crate::version_line().as_bytes());
        for input in &records.inputs {
            record(0x10, input.as_os_str().as_encoded_bytes());
        }
        for missing in records.missing.difference(&records.inputs) {
            record(0x11, missing.as_os_str().as_encoded_bytes());
        }
        record(0x40, options.output_path().as_os_str().as_encoded_bytes());
        std::fs::write(path, bytes).map_err(|e| Error::io(path, e))
    }
}

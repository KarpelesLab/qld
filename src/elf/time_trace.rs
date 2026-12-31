//! `--time-trace`: the stages of the link as a Chrome trace, the JSON that
//! `chrome://tracing`, Perfetto and Speedscope read, and lld writes.

#![deny(clippy::arithmetic_side_effects)]

use std::fmt::Write as _;
use std::path::PathBuf;
use std::sync::{Mutex, PoisonError};
use std::time::Instant;

use crate::args::{self, LinkOptions};
use crate::error::{Error, Result};

/// One stage: its name, start and duration, in microseconds.
type Stage = (String, u128, u128);

/// The stages of a link so far.
pub struct TimeTrace<'o> {
    options: &'o args::TimeTrace,
    start: Instant,
    stages: Mutex<Vec<Stage>>,
}

impl<'o> TimeTrace<'o> {
    /// A trace of the link that began at `start`.
    pub fn new(options: &'o args::TimeTrace, start: Instant) -> Self {
        Self {
            options,
            start,
            stages: Mutex::new(Vec::new()),
        }
    }

    /// Records that the stage `name`, which began when the last one ended,
    /// is over.
    pub fn stage(&self, name: &str) {
        let now = self.start.elapsed().as_micros();
        let mut stages = self.stages.lock().unwrap_or_else(PoisonError::into_inner);
        let begin = stages
            .last()
            .map_or(0, |(_, begin, duration)| begin.saturating_add(*duration));
        stages.push((name.to_owned(), begin, now.saturating_sub(begin)));
    }

    /// Writes the trace.
    ///
    /// # Errors
    ///
    /// Returns [`Error::Io`] if the file cannot be written.
    pub fn write(&self, options: &LinkOptions) -> Result<()> {
        let pid = std::process::id();
        let mut text = String::from("{\"traceEvents\":[");
        let mut event = |name: &str, begin: u128, duration: u128| {
            // Names are qld's own: letters, spaces and dashes.
            let _ = write!(
                text,
                "{{\"pid\":{pid},\"tid\":{pid},\"ts\":{begin},\"ph\":\"X\",\"dur\":{duration},\
                 \"name\":\"{name}\"}},"
            );
        };
        event("link", 0, self.start.elapsed().as_micros());
        let stages = self.stages.lock().unwrap_or_else(PoisonError::into_inner);
        for (name, begin, duration) in stages.iter() {
            if *duration >= u128::from(self.options.granularity) {
                event(name, *begin, *duration);
            }
        }
        let _ = writeln!(
            text,
            "{{\"pid\":{pid},\"tid\":{pid},\"ts\":0,\"ph\":\"M\",\"name\":\"process_name\",\
             \"args\":{{\"name\":\"qld\"}}}}]}}"
        );
        let path = match &self.options.path {
            Some(path) if path.as_os_str() == "-" => {
                args::TextOutput::stdout().write(&text);
                return Ok(());
            }
            Some(path) => path.clone(),
            None => {
                let mut path = options.output_path().into_os_string();
                path.push(".time-trace");
                PathBuf::from(path)
            }
        };
        std::fs::write(&path, text).map_err(|e| Error::io(&path, e))
    }
}

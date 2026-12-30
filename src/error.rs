//! Fatal error type.
//!
//! Only errors that stop the link are returned as [`Error`]. Anything the link
//! can continue past is a [`crate::diag::Diagnostic`] instead.
//!
//! Parsing code must never panic on malformed input: bounds-check every
//! offset, use checked arithmetic, and return [`Error::Malformed`].

use std::fmt;
use std::path::PathBuf;

/// Result alias used throughout qld: `Result<T>` is
/// `std::result::Result<T, qld::Error>`.
pub type Result<T, E = Error> = std::result::Result<T, E>;

/// A fatal linker error.
///
/// The enum is `#[non_exhaustive]`: a `match` on it needs a wildcard arm,
/// because later versions add variants. Its struct variants
/// ([`Malformed`](Self::Malformed), [`Io`](Self::Io),
/// [`Reported`](Self::Reported)) are `#[non_exhaustive]` too, so that
/// fields can be added: match them with `..`, and build them with
/// [`Error::malformed`], [`Error::malformed_member`], [`Error::io`],
/// `From<std::io::Error>` and [`Error::reported`]. The
/// [`Display`](fmt::Display) text is what the `qld` binary prints after
/// `qld: error: `.
///
/// ```no_run
/// use qld::diag::Collect;
///
/// let options = qld::LinkOptions::new();
/// let diagnostics = Collect::new();
/// match qld::link(&options, &diagnostics) {
///     Ok(()) => {}
///     // The errors are in the sink; this only says how many there were.
///     Err(qld::Error::Reported { errors, .. }) => {
///         eprintln!("link failed with {errors} error(s)");
///     }
///     Err(qld::Error::Cancelled) => eprintln!("cancelled"),
///     Err(qld::Error::Io { path: Some(path), source, .. }) => {
///         eprintln!("{}: {source}", path.display());
///     }
///     Err(error) => eprintln!("qld: error: {error}"),
/// }
/// ```
#[non_exhaustive]
#[derive(Debug)]
pub enum Error {
    /// An input file could not be parsed.
    #[non_exhaustive]
    Malformed {
        /// The file the problem was found in.
        file: PathBuf,
        /// Archive member name, when the file is an archive.
        member: Option<String>,
        /// Byte offset of the problem within the file.
        offset: u64,
        /// What was wrong, phrased as a noun ("section header table").
        what: String,
    },
    /// A linker script could not be parsed or evaluated. Renders as
    /// `file:line:column: message`, the form GNU tools use.
    Script(Box<crate::script::ScriptError>),
    /// An I/O operation failed.
    #[non_exhaustive]
    Io {
        /// The path being operated on, if any.
        path: Option<PathBuf>,
        /// The underlying error.
        source: std::io::Error,
    },
    /// A command-line option was not recognized, or its value was invalid.
    Option(String),
    /// A library or linker script named on the command line was not found in
    /// any search directory. The message is GNU-style: `cannot find -lfoo`.
    NotFound(String),
    /// A hard limit was exceeded (more than 2^32 input files, symbols, …).
    Limit(String),
    /// An LTO plugin could not be used, or an IR input has no plugin to
    /// compile it.
    Plugin(String),
    /// An internal invariant was violated: a bug in qld, such as a backend
    /// handing a pass an inconsistent layout. Never caused by input files.
    Internal(String),
    /// The link failed because of errors already reported to the diagnostic
    /// sink (for example undefined symbols).
    #[non_exhaustive]
    Reported {
        /// How many errors were reported.
        errors: usize,
    },
    /// A feature that qld intends to support is not implemented yet. The
    /// message names the feature.
    Unimplemented(String),
    /// The link was cancelled through
    /// [`LinkOptions::cancel`](crate::args::LinkOptions::cancel).
    Cancelled,
}

impl Error {
    /// Creates an [`Error::Io`] that names the path involved.
    ///
    /// ```
    /// let source = std::io::Error::from(std::io::ErrorKind::NotFound);
    /// let error = qld::Error::io("missing.o", source);
    /// assert!(error.to_string().starts_with("missing.o: "));
    /// ```
    #[must_use]
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: Some(path.into()),
            source,
        }
    }

    /// Creates an [`Error::Malformed`] for a file with no archive member.
    ///
    /// ```
    /// let error = qld::Error::malformed("a.o", 0x40, "section header table");
    /// assert_eq!(
    ///     error.to_string(),
    ///     "a.o: malformed section header table at offset 0x40",
    /// );
    /// ```
    #[must_use]
    pub fn malformed(path: impl Into<PathBuf>, offset: u64, what: impl Into<String>) -> Self {
        Self::Malformed {
            file: path.into(),
            member: None,
            offset,
            what: what.into(),
        }
    }

    /// Creates an [`Error::Malformed`] for a member of an archive.
    ///
    /// ```
    /// let error = qld::Error::malformed_member("libx.a", "a.o", 0x40, "symbol table");
    /// assert_eq!(
    ///     error.to_string(),
    ///     "libx.a(a.o): malformed symbol table at offset 0x40",
    /// );
    /// ```
    #[must_use]
    pub fn malformed_member(
        path: impl Into<PathBuf>,
        member: impl Into<String>,
        offset: u64,
        what: impl Into<String>,
    ) -> Self {
        Self::Malformed {
            file: path.into(),
            member: Some(member.into()),
            offset,
            what: what.into(),
        }
    }

    /// Creates an [`Error::Reported`]: the link failed because of `errors`
    /// errors already reported to the diagnostic sink. A
    /// [`DiagnosticSink`](crate::DiagnosticSink) wrapper or a caller that
    /// reports parse warnings as errors returns it.
    ///
    /// ```
    /// let error = qld::Error::reported(2);
    /// assert!(matches!(error, qld::Error::Reported { errors: 2, .. }));
    /// assert_eq!(error.to_string(), "2 errors");
    /// ```
    #[must_use]
    pub fn reported(errors: usize) -> Self {
        Self::Reported { errors }
    }
}

impl fmt::Display for Error {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        match self {
            Self::Malformed {
                file,
                member,
                offset,
                what,
            } => {
                write!(f, "{}", file.display())?;
                if let Some(member) = member {
                    write!(f, "({member})")?;
                }
                write!(f, ": malformed {what} at offset {offset:#x}")
            }
            Self::Io {
                path: Some(path),
                source,
            } => write!(f, "{}: {source}", path.display()),
            Self::Io { path: None, source } => write!(f, "{source}"),
            Self::Script(error) => write!(f, "{error}"),
            Self::Option(message) | Self::NotFound(message) => write!(f, "{message}"),
            Self::Limit(message) => write!(f, "limit exceeded: {message}"),
            Self::Plugin(message) => write!(f, "{message}"),
            Self::Internal(message) => write!(f, "internal error: {message}"),
            Self::Reported { errors } if *errors == 1 => write!(f, "1 error"),
            Self::Reported { errors } => write!(f, "{errors} errors"),
            Self::Unimplemented(what) => write!(f, "not implemented yet: {what}"),
            Self::Cancelled => f.write_str("link cancelled"),
        }
    }
}

impl std::error::Error for Error {
    fn source(&self) -> Option<&(dyn std::error::Error + 'static)> {
        match self {
            Self::Io { source, .. } => Some(source),
            Self::Script(error) => Some(error.as_ref()),
            _ => None,
        }
    }
}

/// An I/O error with no path: [`Error::Io`] with `path: None`. Prefer
/// [`Error::io`] where the path is known.
impl From<std::io::Error> for Error {
    fn from(source: std::io::Error) -> Self {
        Self::Io { path: None, source }
    }
}

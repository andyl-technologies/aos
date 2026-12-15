//! Parsed compiler argument values, dispositions, errors, and conversion traits.

// Copyright 2016 Mozilla Foundation
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

// Adapted from sccache 8396f0209d74d496b7cb27cdf323cd3ff8d4a291.

use std::error::Error;
use std::ffi::OsString;
use std::fmt::{self, Debug, Display};
use std::path::PathBuf;
use std::result::Result as StdResult;

/// Result type returned by compiler argument parsers.
pub type ArgParseResult<T> = StdResult<T, ArgParseError>;

/// Error returned when a compiler argument cannot be parsed.
#[derive(Debug, PartialEq, Eq)]
pub enum ArgParseError {
    /// A flag requiring a value appeared at the end of the argument list.
    UnexpectedEndOfArgs,
    /// An argument requiring UTF-8 contained non-UTF-8 bytes.
    InvalidUnicode(OsString),
    /// A flag-specific parser rejected the value.
    Other(&'static str),
}

impl Display for ArgParseError {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        let s = match self {
            ArgParseError::UnexpectedEndOfArgs => "Unexpected end of args".into(),
            ArgParseError::InvalidUnicode(s) => format!("String {:?} contained invalid unicode", s),
            ArgParseError::Other(s) => format!("Arg-specific parsing failed: {}", s),
        };
        write!(f, "{}", s)
    }
}

impl Error for ArgParseError {
    fn cause(&self) -> Option<&dyn Error> {
        None
    }
}

/// Optional ASCII byte separating a flag name from its concatenated value (for example `b'='`).
pub type Delimiter = Option<u8>;

/// Representation of a parsed argument.
///
/// The type parameter `T` contains the parsed information for this argument,
/// for use during argument handling (typically an enum to allow switching
/// on the different kinds of argument). `Flag`s may contain a simple
/// variant which influences how to do caching, whereas `WithValue`s could
/// be a struct variant with parsed data from the value.
#[derive(PartialEq, Eq, Clone, Debug)]
pub enum Argument<T> {
    /// Unknown non-flag argument; e.g. `"foo"`.
    Raw(OsString),
    /// Unknown flag argument; e.g. `"-foo"`.
    UnknownFlag(OsString),
    /// Known flag argument; e.g. `"-bar"`.
    Flag(&'static str, T),
    /// Known argument with a value; e.g. `"-qux bar"`, where the way the
    /// value is passed is described by [`ArgDisposition`].
    WithValue(&'static str, T, ArgDisposition),
}

/// How a value is passed to an argument with a value.
#[derive(PartialEq, Eq, Clone, Debug)]
pub enum ArgDisposition {
    /// As `"-arg value"`.
    Separated,
    /// As `"-arg value"`, but `"-arg<delimiter>value"` would be valid too.
    CanBeConcatenated(Delimiter),
    /// As `"-arg<delimiter>value"`, but `"-arg value"` would be valid too.
    CanBeSeparated(Delimiter),
    /// As `"-arg<delimiter>value"`.
    Concatenated(Delimiter),
}

/// Target disposition for [`Argument::normalize`].
pub enum NormalizedDisposition {
    /// Emit flag and value as two separate argv elements.
    Separated,
    /// Emit flag and value concatenated in one argv element.
    Concatenated,
}

impl<T: ArgumentValue> Argument<T> {
    /// For arguments that allow both a concatenated or separated disposition,
    /// normalize a parsed argument to a preferred disposition.
    pub fn normalize(self, disposition: NormalizedDisposition) -> Self {
        match self {
            Argument::WithValue(s, v, ArgDisposition::CanBeConcatenated(d))
            | Argument::WithValue(s, v, ArgDisposition::CanBeSeparated(d)) => Argument::WithValue(
                s,
                v,
                match disposition {
                    NormalizedDisposition::Separated => ArgDisposition::Separated,
                    NormalizedDisposition::Concatenated => ArgDisposition::Concatenated(d),
                },
            ),
            a => a,
        }
    }

    /// Returns the flag token or raw argument as an [`OsString`].
    pub fn to_os_string(&self) -> OsString {
        match *self {
            Argument::Raw(ref s) | Argument::UnknownFlag(ref s) => s.clone(),
            Argument::Flag(ref s, _) | Argument::WithValue(ref s, _, _) => s.into(),
        }
    }

    /// Returns the matched static flag name, or `None` for raw/unknown arguments.
    pub fn flag_str(&self) -> Option<&'static str> {
        match *self {
            Argument::Flag(s, _) | Argument::WithValue(s, _, _) => Some(s),
            _ => None,
        }
    }

    /// Returns the parsed payload associated with a known flag or option argument.
    pub fn get_data(&self) -> Option<&T> {
        match *self {
            Argument::Flag(_, ref d) => Some(d),
            Argument::WithValue(_, ref d, _) => Some(d),
            _ => None,
        }
    }

    /// Transforms a parsed argument into an iterator.
    pub fn iter_os_strings(&self) -> Iter<'_, T> {
        Iter {
            arg: self,
            emitted: 0,
        }
    }
}

/// Iterator yielding the argv [`OsString`] elements represented by an [`Argument`].
pub struct Iter<'a, T> {
    arg: &'a Argument<T>,
    emitted: usize,
}

impl<T: ArgumentValue> Iterator for Iter<'_, T> {
    type Item = OsString;

    fn next(&mut self) -> Option<Self::Item> {
        let result = match *self.arg {
            Argument::Raw(ref s) | Argument::UnknownFlag(ref s) => match self.emitted {
                0 => Some(s.clone()),
                _ => None,
            },
            Argument::Flag(s, _) => match self.emitted {
                0 => Some(s.into()),
                _ => None,
            },
            Argument::WithValue(s, ref v, ref d) => match (self.emitted, d) {
                (0, &ArgDisposition::CanBeSeparated(d)) | (0, &ArgDisposition::Concatenated(d)) => {
                    let mut s = OsString::from(s);
                    let v = v.clone().into_arg_os_string();
                    if let Some(d) = d
                        && !v.is_empty()
                    {
                        let mut delimiter_buf = [0_u8; 4];
                        s.push(char::from(d).encode_utf8(&mut delimiter_buf));
                    }
                    s.push(v);
                    Some(s)
                }
                (0, &ArgDisposition::Separated) | (0, &ArgDisposition::CanBeConcatenated(_)) => {
                    Some(s.into())
                }
                (1, &ArgDisposition::Separated) | (1, &ArgDisposition::CanBeConcatenated(_)) => {
                    Some(v.clone().into_arg_os_string())
                }
                _ => None,
            },
        };
        if result.is_some() {
            self.emitted += 1;
        }
        result
    }
}

/// Marker trait for typed values attached to parsed compiler arguments.
pub trait ArgumentValue: IntoArg + Clone + Debug {}

impl<T: IntoArg + Clone + Debug> ArgumentValue for T {}

/// Converts a raw [`OsString`] argument value into a typed payload.
pub trait FromArg: Sized {
    /// Parses `arg` into `Self`.
    ///
    /// # Errors
    ///
    /// Returns an [`ArgParseError`] if `arg` cannot be converted into `Self`.
    fn process(arg: OsString) -> ArgParseResult<Self>;
}

/// Converts a parsed argument value back into argv representation.
pub trait IntoArg: Sized {
    /// Converts `self` back into a raw [`OsString`] argv element.
    fn into_arg_os_string(self) -> OsString;
}

impl FromArg for OsString {
    fn process(arg: OsString) -> ArgParseResult<Self> {
        Ok(arg)
    }
}
impl FromArg for PathBuf {
    fn process(arg: OsString) -> ArgParseResult<Self> {
        Ok(arg.into())
    }
}
impl FromArg for String {
    fn process(arg: OsString) -> ArgParseResult<Self> {
        arg.into_string().map_err(ArgParseError::InvalidUnicode)
    }
}

impl IntoArg for OsString {
    fn into_arg_os_string(self) -> OsString {
        self
    }
}
impl IntoArg for PathBuf {
    fn into_arg_os_string(self) -> OsString {
        self.into()
    }
}
impl IntoArg for String {
    fn into_arg_os_string(self) -> OsString {
        self.into()
    }
}
impl IntoArg for () {
    fn into_arg_os_string(self) -> OsString {
        OsString::new()
    }
}

/// Splits a UTF-8 [`OsString`] argument on the first occurrence of `split`.
///
/// # Errors
///
/// Returns [`ArgParseError::InvalidUnicode`] if `val` is not valid UTF-8.
pub fn split_os_string_arg(val: OsString, split: &str) -> ArgParseResult<(String, Option<String>)> {
    let val = val.into_string().map_err(ArgParseError::InvalidUnicode)?;
    match val.split_once(split) {
        Some((s1, s2)) => Ok((s1.to_owned(), Some(s2.to_owned()))),
        None => Ok((val, None)),
    }
}

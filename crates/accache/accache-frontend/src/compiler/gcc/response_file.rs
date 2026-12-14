//! GNU-style `@file` response-file expansion and tokenization for GCC and Clang.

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

use super::super::response_file::read_bounded_response_file;
pub use super::super::response_file::{MAX_RESPONSE_FILE_BYTES, MAX_RESPONSE_FILE_DEPTH};
use crate::util::OsStrExt;
use std::{
    collections::HashSet,
    ffi::OsString,
    fs,
    path::{Path, PathBuf},
};

enum StackEntry {
    Arg(OsString),
    LeaveFile(PathBuf),
}

/// Iterator expanding GCC/Clang `@file` response-file arguments recursively.
///
/// Tracks the set of currently active canonical response-file paths so cyclic
/// inclusions are rejected cleanly while repeated non-cyclic inclusions still
/// expand. Nesting depth is bounded by [`MAX_RESPONSE_FILE_DEPTH`] and each
/// file read is bounded by [`MAX_RESPONSE_FILE_BYTES`].
pub struct ExpandIncludeFile<'a> {
    cwd: &'a Path,
    stack: Vec<StackEntry>,
    active_files: HashSet<PathBuf>,
    max_depth: usize,
    max_bytes: u64,
}

impl<'a> ExpandIncludeFile<'a> {
    /// Creates an iterator expanding `@file` entries in `args` relative to `cwd`.
    pub fn new(cwd: &'a Path, args: &[OsString]) -> Self {
        Self::with_limits(cwd, args, MAX_RESPONSE_FILE_DEPTH, MAX_RESPONSE_FILE_BYTES)
    }

    fn with_limits(cwd: &'a Path, args: &[OsString], max_depth: usize, max_bytes: u64) -> Self {
        ExpandIncludeFile {
            stack: args
                .iter()
                .rev()
                .map(|a| StackEntry::Arg(a.to_owned()))
                .collect(),
            cwd,
            active_files: HashSet::new(),
            max_depth,
            max_bytes,
        }
    }

    #[cfg(test)]
    pub(crate) fn with_test_limits(
        cwd: &'a Path,
        args: &[OsString],
        max_depth: usize,
        max_bytes: u64,
    ) -> Self {
        Self::with_limits(cwd, args, max_depth, max_bytes)
    }
}

impl Iterator for ExpandIncludeFile<'_> {
    type Item = OsString;

    fn next(&mut self) -> Option<OsString> {
        loop {
            let arg = match self.stack.pop()? {
                StackEntry::LeaveFile(path) => {
                    self.active_files.remove(&path);
                    continue;
                }
                StackEntry::Arg(arg) => arg,
            };

            let Some(suffix) = arg.split_prefix("@") else {
                return Some(arg);
            };
            if suffix.is_empty() || self.active_files.len() >= self.max_depth {
                return Some(arg);
            }

            let file = self.cwd.join(suffix);

            // According to gcc [1], @file means:
            //
            //     Read command-line options from file. The options read are
            //     inserted in place of the original @file option. If file does
            //     not exist, or cannot be read, then the option will be
            //     treated literally, and not removed.
            //
            //     Options in file are separated by whitespace. A
            //     whitespace character may be included in an option by
            //     surrounding the entire option in either single or double
            //     quotes. Any character (including a backslash) may be
            //     included by prefixing the character to be included with
            //     a backslash. The file may itself contain additional
            //     @file options; any such options will be processed
            //     recursively.
            //
            // If canonicalization fails, the file is already active on the
            // recursion stack, nesting exceeds `max_depth`, or reading exceeds
            // `max_bytes` or fails, we return the original `@file` argument.
            // The parser treats any surviving `@file` as `TooHard` and refuses
            // to cache, falling back to invoking the compiler directly.
            //
            // [1]: https://gcc.gnu.org/onlinedocs/gcc/Overall-Options.html#Overall-Options
            let Ok(canonical) = fs::canonicalize(&file) else {
                return Some(arg);
            };
            if self.active_files.contains(&canonical) {
                return Some(arg);
            }

            let Ok(contents) = read_bounded_response_file(&canonical, self.max_bytes) else {
                return Some(arg);
            };
            let new_args = split_gnu_response_file_args(&contents);
            if new_args.is_empty() {
                continue;
            }

            self.active_files.insert(canonical.clone());
            self.stack.push(StackEntry::LeaveFile(canonical));
            self.stack
                .extend(new_args.into_iter().rev().map(StackEntry::Arg));
        }
    }
}

/// Split the contents of a GCC/Clang `@response` file into arguments.
///
/// This mirrors `llvm::cl::TokenizeGNUCommandLine`, the routine Clang (and,
/// equivalently, GCC) uses to parse response files:
///
///  - Arguments are separated by whitespace.
///  - A single- or double-quoted string is part of a single argument; the
///    surrounding quotes are removed and may abut unquoted text (`a"b"c` is one
///    argument `abc`).
///  - A backslash escapes the following character, which is taken literally.
///    Backslashes are literal inside single quotes, but still escape inside
///    double quotes.
///  - Empty quoted strings (`""`) produce no argument. This matches Clang;
///    GCC's `buildargv` would instead emit an empty argument, but a bare `""`
///    argument is meaningless to a compiler so the difference is immaterial.
///
/// Whitespace is restricted to ASCII, matching the compilers' own tokenizers
/// (a non-ASCII Unicode space inside a filename must not split an argument).
pub fn split_gnu_response_file_args(contents: &str) -> Vec<OsString> {
    let mut args = Vec::new();
    let mut token = String::new();
    let mut chars = contents.chars();

    while let Some(c) = chars.next() {
        match c {
            c if c.is_ascii_whitespace() => {
                if !token.is_empty() {
                    args.push(OsString::from(std::mem::take(&mut token)));
                }
            }
            '\\' => {
                // A backslash escapes the next character, if any.
                if let Some(next) = chars.next() {
                    token.push(next);
                }
            }
            '\'' | '"' => {
                let quote = c;
                while let Some(qc) = chars.next() {
                    if qc == quote {
                        break;
                    }
                    // Backslash escapes inside double-quoted strings only.
                    if quote == '"' && qc == '\\' {
                        if let Some(next) = chars.next() {
                            token.push(next);
                        }
                    } else {
                        token.push(qc);
                    }
                }
            }
            c => token.push(c),
        }
    }

    if !token.is_empty() {
        args.push(OsString::from(token));
    }

    args
}

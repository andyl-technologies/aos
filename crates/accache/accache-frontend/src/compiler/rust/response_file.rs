//! `rustc` `@file` and `@shell:file` response-file expansion and splitting.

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

/// Split the contents of a rustc `@response` file into arguments.
///
/// rustc reads response files by splitting on newlines, trimming whitespace,
/// and skipping empty lines. It does not support quoting or backslash escaping
/// (unlike GCC), and does not recursively expand `@file` directives found
/// inside a response file.
///
/// Rustc reference: <https://github.com/rust-lang/rust/blob/main/compiler/rustc_driver_impl/src/args.rs>.
pub fn split_rust_response_file_args(contents: &str) -> Vec<OsString> {
    contents
        .lines()
        .map(|line| line.trim())
        .filter(|line| !line.is_empty())
        .map(OsString::from)
        .collect()
}

/// Splits a rustc `@shell:path` file using its opt-in POSIX quoting rules.
pub fn split_rust_shell_response_file_args(contents: &str) -> Option<Vec<OsString>> {
    shlex::split(contents).map(|args| args.into_iter().map(OsString::from).collect())
}

struct ResponseArgument {
    value: OsString,
    literal: bool,
}

enum StackEntry {
    Arg(ResponseArgument),
    LeaveFile(PathBuf),
}

/// Iterator expanding `rustc` `@file` and `@shell:file` response-file arguments.
///
/// Tracks active canonical paths to reject cyclic inclusions while allowing
/// repeated non-cyclic inclusions. Nesting depth is bounded by
/// [`MAX_RESPONSE_FILE_DEPTH`] and file reads are bounded by
/// [`MAX_RESPONSE_FILE_BYTES`].
pub struct ExpandResponseFile<'a> {
    cwd: &'a Path,
    stack: Vec<StackEntry>,
    active_files: HashSet<PathBuf>,
    shell_argfiles: bool,
    next_is_unstable_option: bool,
    max_depth: usize,
    max_bytes: u64,
}

impl<'a> ExpandResponseFile<'a> {
    /// Creates an iterator expanding response files in `args` relative to `cwd`.
    pub fn new(cwd: &'a Path, args: &[OsString]) -> Self {
        Self::with_limits(cwd, args, MAX_RESPONSE_FILE_DEPTH, MAX_RESPONSE_FILE_BYTES)
    }

    fn with_limits(cwd: &'a Path, args: &[OsString], max_depth: usize, max_bytes: u64) -> Self {
        ExpandResponseFile {
            stack: args
                .iter()
                .rev()
                .map(|arg| {
                    StackEntry::Arg(ResponseArgument {
                        value: arg.to_owned(),
                        literal: false,
                    })
                })
                .collect(),
            cwd,
            active_files: HashSet::new(),
            shell_argfiles: false,
            next_is_unstable_option: false,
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

    fn observed_argument(&mut self, arg: OsString) -> OsString {
        // rustc enables shell argfiles when it encounters this unstable flag,
        // so the flag must precede the @shell:path that uses it.
        if let Some(option) = arg.to_str() {
            if self.next_is_unstable_option {
                self.shell_argfiles |= option == "shell-argfiles";
                self.next_is_unstable_option = false;
            } else if option == "-Z" {
                self.next_is_unstable_option = true;
            } else {
                self.shell_argfiles |= option == "-Zshell-argfiles";
            }
        } else {
            self.next_is_unstable_option = false;
        }
        arg
    }
}

impl Iterator for ExpandResponseFile<'_> {
    type Item = OsString;

    fn next(&mut self) -> Option<OsString> {
        loop {
            let ResponseArgument {
                value: arg,
                literal,
            } = match self.stack.pop()? {
                StackEntry::LeaveFile(path) => {
                    self.active_files.remove(&path);
                    continue;
                }
                StackEntry::Arg(entry) => entry,
            };

            if literal {
                return Some(self.observed_argument(arg));
            }
            let Some(path) = arg.split_prefix("@") else {
                return Some(self.observed_argument(arg));
            };
            if path.is_empty() || self.active_files.len() >= self.max_depth {
                return Some(self.observed_argument(arg));
            }

            if self.shell_argfiles
                && let Some(shell_path) = arg.to_str().and_then(|text| text.strip_prefix("@shell:"))
            {
                let shell_file = self.cwd.join(shell_path);
                let Ok(contents) = read_bounded_response_file(&shell_file, self.max_bytes) else {
                    return Some(self.observed_argument(arg));
                };
                let Some(arguments) = split_rust_shell_response_file_args(&contents) else {
                    return Some(self.observed_argument(arg));
                };
                // rustc does not recursively expand @file tokens produced by
                // an argfile. Keep those tokens literal in the execution argv.
                self.stack.extend(arguments.into_iter().rev().map(|arg| {
                    StackEntry::Arg(ResponseArgument {
                        value: arg,
                        literal: true,
                    })
                }));
                continue;
            }

            let file = self.cwd.join(path);
            let Ok(canonical) = fs::canonicalize(&file) else {
                return Some(self.observed_argument(arg));
            };
            if self.active_files.contains(&canonical) {
                return Some(self.observed_argument(arg));
            }

            let Ok(contents) = read_bounded_response_file(&canonical, self.max_bytes) else {
                return Some(self.observed_argument(arg));
            };
            let new_args = split_rust_response_file_args(&contents);
            if new_args.is_empty() {
                continue;
            }

            self.active_files.insert(canonical.clone());
            self.stack.push(StackEntry::LeaveFile(canonical));
            self.stack.extend(new_args.into_iter().rev().map(|arg| {
                StackEntry::Arg(ResponseArgument {
                    value: arg,
                    literal: false,
                })
            }));
        }
    }
}

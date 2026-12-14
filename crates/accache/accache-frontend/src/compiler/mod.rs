//! Compiler command-line parsers and shared compilation argument models.
//!
//! Submodules implement flag-table parsing ([`args`]), shared C/C++ types ([`c`]),
//! and driver-specific argument extraction for [`gcc`], [`clang`], and [`rust`].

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

#[macro_use]
pub mod args;
mod response_file;
mod types;
pub use types::*;
/// Shared C/C++ parsed argument structures and compiler-kind discriminants.
pub mod c;
/// Clang-specific compiler flag tables and profile-path resolution.
pub mod clang;
/// GCC compiler flag tables, `@file` response expansion, and argument parser.
pub mod gcc;
/// `rustc` compiler flag tables, response-file expansion, and argument parser.
pub mod rust;

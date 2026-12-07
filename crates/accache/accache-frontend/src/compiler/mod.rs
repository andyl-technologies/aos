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

//! Compiler command-line parsers and shared compilation argument models.
//!
//! Submodules implement flag-table parsing ([`args`]), shared C/C++ types ([`c`]),
//! and driver-specific argument extraction for [`gcc`], [`clang`], and [`rust`].

#[macro_use]
mod counted_array;
#[macro_use]
pub mod args;
#[macro_use]
mod types;
pub use types::*;
pub mod c;
pub mod gcc;
pub mod clang;
pub mod rust;

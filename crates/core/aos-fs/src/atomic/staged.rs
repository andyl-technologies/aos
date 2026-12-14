//! Incrementally written temporary file with atomic publication and drop cleanup.

use std::ffi::{OsStr, OsString};
use std::fs::{self, File};
use std::io::{self, Write};
use std::os::fd::OwnedFd;
use std::path::Path;

use rustix::fs::{AtFlags, fsync, unlinkat};

use super::{
    AtomicWriteOptions, Durability, FsError, OverwritePolicy, apply_ownership_and_mode,
    create_unique_temp, io_err, open_directory, rename_entry, split_parent_and_name,
};

/// Streaming temporary file staged for atomic publication at a destination path.
///
/// Callers write incrementally through [`Self::as_file_mut`], [`Self::write_all`],
/// or [`io::Write`], then atomically publish the completed file with
/// [`Self::persist`]. Dropping a [`StagedFile`] before publication removes the
/// temporary file automatically so interrupted writes never leave partial files
/// behind.
#[derive(Debug)]
pub struct StagedFile {
    stage_dir: OwnedFd,
    temp_name: OsString,
    dest_dir: Option<OwnedFd>,
    dest_name: OsString,
    file: Option<File>,
    persisted: bool,
}

impl StagedFile {
    /// Creates a new staged file in the parent directory of `destination`.
    ///
    /// Applies [`AtomicWriteOptions::create_parents`], [`AtomicWriteOptions::ownership`],
    /// and [`AtomicWriteOptions::mode`] immediately on the staged descriptor.
    ///
    /// # Errors
    ///
    /// Returns [`FsError`] if `destination` lacks a parent or file name, parent
    /// creation or opening fails, or temporary file creation or metadata setup
    /// fails.
    pub fn new(destination: &Path, options: AtomicWriteOptions) -> Result<Self, FsError> {
        let (parent, name) = split_parent_and_name(destination)?;
        if options.create_parents {
            fs::create_dir_all(parent).map_err(|source| FsError::Io {
                operation: "creating parent directories",
                source,
            })?;
        }

        let stage_dir = open_directory(parent, "opening parent directory")?;
        Self::create_staged(stage_dir, None, name, options)
    }

    /// Creates a new staged file inside `stage_dir` that will be published at
    /// `destination`.
    ///
    /// `stage_dir` and the parent directory of `destination` must reside on the
    /// same filesystem so the final `renameat` is atomic.
    ///
    /// # Errors
    ///
    /// Returns [`FsError`] if `destination` lacks a parent or file name, either
    /// directory cannot be opened, or temporary file creation or metadata setup
    /// fails.
    pub fn new_in(
        stage_dir: &Path,
        destination: &Path,
        options: AtomicWriteOptions,
    ) -> Result<Self, FsError> {
        let (dest_parent, name) = split_parent_and_name(destination)?;
        if options.create_parents {
            fs::create_dir_all(dest_parent).map_err(|source| FsError::Io {
                operation: "creating parent directories",
                source,
            })?;
        }

        let stage_fd = open_directory(stage_dir, "opening staging directory")?;
        let dest_fd = open_directory(dest_parent, "opening destination parent directory")?;
        Self::create_staged(stage_fd, Some(dest_fd), name, options)
    }

    fn create_staged(
        stage_dir: OwnedFd,
        dest_dir: Option<OwnedFd>,
        dest_name: &OsStr,
        options: AtomicWriteOptions,
    ) -> Result<Self, FsError> {
        let (temp_name, file) = create_unique_temp(&stage_dir, dest_name)?;
        if let Err(error) = apply_ownership_and_mode(&file, options) {
            drop(file);
            let _ = unlinkat(&stage_dir, &temp_name, AtFlags::empty());
            return Err(error);
        }

        Ok(Self {
            stage_dir,
            temp_name,
            dest_dir,
            dest_name: dest_name.to_os_string(),
            file: Some(file),
            persisted: false,
        })
    }

    /// Returns a shared reference to the underlying staged [`File`].
    #[must_use]
    pub fn as_file(&self) -> &File {
        match self.file.as_ref() {
            Some(file) => file,
            None => unreachable!("StagedFile holds a file until persisted or dropped"),
        }
    }

    /// Returns a mutable reference to the underlying staged [`File`].
    #[must_use]
    pub fn as_file_mut(&mut self) -> &mut File {
        match self.file.as_mut() {
            Some(file) => file,
            None => unreachable!("StagedFile holds a file until persisted or dropped"),
        }
    }

    /// Writes all `bytes` to the staged file.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Io`] if writing fails.
    pub fn write_all(&mut self, bytes: &[u8]) -> Result<(), FsError> {
        self.as_file_mut()
            .write_all(bytes)
            .map_err(|source| FsError::Io {
                operation: "writing staged temporary file",
                source,
            })
    }

    /// Flushes and atomically publishes the staged file at its destination.
    ///
    /// When `durability` is [`Durability::Full`], syncs the file before
    /// renaming and syncs the destination parent directory afterward. If any
    /// step fails before rename completes, the staged temporary file is removed
    /// on drop.
    ///
    /// # Errors
    ///
    /// Returns [`FsError::Io`] if syncing or renaming fails (including
    /// `AlreadyExists` under [`OverwritePolicy::FailIfExists`]).
    pub fn persist(
        mut self,
        overwrite: OverwritePolicy,
        durability: Durability,
    ) -> Result<(), FsError> {
        let Some(file) = self.file.take() else {
            unreachable!("StagedFile holds a file until persisted or dropped");
        };

        if durability == Durability::Full {
            file.sync_all().map_err(|source| FsError::Io {
                operation: "syncing staged temporary file",
                source,
            })?;
        }
        drop(file);

        let target_dir = self.dest_dir.as_ref().unwrap_or(&self.stage_dir);
        rename_entry(
            &self.stage_dir,
            &self.temp_name,
            target_dir,
            &self.dest_name,
            overwrite,
        )?;
        self.persisted = true;

        if durability == Durability::Full {
            fsync(target_dir).map_err(|error| io_err("syncing parent directory", error))?;
        }

        Ok(())
    }
}

impl Write for StagedFile {
    fn write(&mut self, buf: &[u8]) -> io::Result<usize> {
        self.as_file_mut().write(buf)
    }

    fn flush(&mut self) -> io::Result<()> {
        self.as_file_mut().flush()
    }
}

impl Drop for StagedFile {
    fn drop(&mut self) {
        if !self.persisted {
            let _ = self.file.take();
            let _ = unlinkat(&self.stage_dir, &self.temp_name, AtFlags::empty());
        }
    }
}

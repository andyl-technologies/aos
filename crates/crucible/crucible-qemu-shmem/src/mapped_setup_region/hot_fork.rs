//! Aggregate hot-fork producer and consumer admission for mapped rings.

#[path = "hot_fork/image.rs"]
mod image;

pub use image::{HOT_FORK_RING_IMAGE_SCHEMA_VERSION, HotForkRingImage, HotForkRingImageError};

use super::*;
use crate::ABI_VERSION;
use image::{
    HOT_FORK_RING_IMAGE_HELD_STATE, HOT_FORK_RING_IMAGE_SEGMENT_COUNT, HotForkRingImageSegment,
    canonical_image_len, image_digest, image_digest_hasher, ring_image_ranges,
};

const SPARSE_COPY_PAGE_BYTES: usize = 4096;
const DIGEST_SUPERBLOCK_BYTES: usize = 64 * 1024;
const MAX_SPARSE_TEMPLATE_BYTES: usize = 8 * 1024 * 1024;

#[derive(Clone, Debug, PartialEq, Eq)]
struct SparseRingChunk {
    offset: usize,
    bytes: Box<[u8]>,
}

/// Reusable sparse blueprint of one verified held ring image.
///
/// Retains only the non-zero page-aligned chunks of a held source mapping
/// alongside its exact canonical BLAKE3 digest. Subsequent clones from the
/// same frozen template verify every byte of the live source against this
/// blueprint (non-zero chunks for exact equality, all remaining bytes for zero)
/// before reusing the authenticated digest, falling back to full BLAKE3 hashing
/// if even one byte differs.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct HotForkSparseRingTemplate {
    layout: RegionLayout,
    summary: HotForkRingImageSummary,
    segments: [Vec<SparseRingChunk>; HOT_FORK_RING_IMAGE_SEGMENT_COUNT],
}

impl HotForkSparseRingTemplate {
    /// Returns the authenticated summary recorded when this template was built.
    #[must_use]
    pub const fn summary(&self) -> HotForkRingImageSummary {
        self.summary
    }
}

/// Authenticated digest, length, and barrier summary for one held ring image.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct HotForkRingImageSummary {
    digest: [u8; 32],
    canonical_len: usize,
    barrier: MappedRingIoBarrierSnapshot,
}

impl HotForkRingImageSummary {
    /// Returns the exact BLAKE3 transfer-integrity digest of the canonical image.
    #[must_use]
    pub const fn digest(self) -> [u8; 32] {
        self.digest
    }

    /// Returns the exact canonical byte length of the represented ring image.
    #[must_use]
    pub const fn canonical_len(self) -> usize {
        self.canonical_len
    }

    /// Returns the exact held barrier snapshot authenticated across the transfer.
    #[must_use]
    pub const fn barrier(self) -> MappedRingIoBarrierSnapshot {
        self.barrier
    }
}

/// Exact aggregate state of every ring I/O barrier in one setup region.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub struct MappedRingIoBarrierSnapshot {
    ring_count: u64,
    held_rings: u64,
    producers_in_flight: u64,
    consumers_in_flight: u64,
}

/// Failure while changing whether a setup-region mapping survives `fork(2)`.
#[derive(Debug, Error)]
pub enum HotForkMappingDispositionError {
    /// The current operating system has no supported mapping-inheritance API.
    #[error("hot-fork mapping inheritance disposition is unsupported on this platform")]
    Unsupported,
    /// Linux rejected the requested mapping-inheritance transition.
    #[error("{operation} for the hot-fork setup-region mapping failed")]
    Madvise {
        /// Stable transition name.
        operation: &'static str,
        /// Underlying operating-system failure.
        #[source]
        source: std::io::Error,
    },
}

/// Failure to install a branch-private setup mapping in a fork child.
#[derive(Clone, Debug, Error, PartialEq, Eq)]
pub enum HotForkChildMappingInstallError {
    /// The current operating system has no supported exact-address mapping API.
    #[error("hot-fork child setup mapping is unsupported on this platform")]
    Unsupported,
    /// The destination descriptor could not be authenticated.
    #[error("hot-fork child setup descriptor inspection failed")]
    Inspect {
        /// Underlying descriptor inspection failure.
        source: SetupRegionMapError,
    },
    /// The expected destination length differs from the source mapping length.
    #[error(
        "hot-fork child setup length {destination_length} differs from source length {source_length}"
    )]
    LengthMismatch {
        /// Retained source mapping length.
        source_length: u64,
        /// Expected destination descriptor length.
        destination_length: u64,
    },
    /// The destination aliases the template's source backing object.
    #[error("hot-fork child setup descriptor aliases the template source")]
    SourceAlias,
    /// The descriptor identity differs from the authenticated expected basis.
    #[error("hot-fork child setup descriptor identity mismatch")]
    IdentityMismatch {
        /// Exact identity expected by the child plan.
        expected: SetupRegionBackingIdentity,
        /// Identity observed immediately before mapping.
        actual: SetupRegionBackingIdentity,
    },
    /// The source virtual address is still occupied in this process.
    #[error("hot-fork child setup address is still occupied")]
    AddressOccupied,
    /// Linux rejected the exact-address shared mapping.
    #[error("hot-fork child setup mmap failed with errno {errno}")]
    MmapFailed {
        /// Raw operating-system error number.
        errno: i32,
    },
}

impl MappedRingIoBarrierSnapshot {
    /// Returns the exact number of ring headers in the validated region layout.
    #[must_use]
    pub const fn ring_count(self) -> u64 {
        self.ring_count
    }

    /// Returns the number of rings whose producer and consumer barriers are held.
    #[must_use]
    pub const fn held_rings(self) -> u64 {
        self.held_rings
    }

    /// Returns the checked aggregate of already-admitted producer operations.
    #[must_use]
    pub const fn producers_in_flight(self) -> u64 {
        self.producers_in_flight
    }

    /// Returns the checked aggregate of already-admitted consumer operations.
    #[must_use]
    pub const fn consumers_in_flight(self) -> u64 {
        self.consumers_in_flight
    }

    /// Returns whether every ring is held and every admitted I/O operation returned.
    #[must_use]
    pub const fn quiescent(self) -> bool {
        self.ring_count != 0
            && self.held_rings == self.ring_count
            && self.producers_in_flight == 0
            && self.consumers_in_flight == 0
    }
}

#[derive(Clone, Copy)]
enum BarrierAction {
    Hold,
    Query,
    Release,
}

impl MappedSetupRegion {
    /// Installs an authenticated branch-private mapping at the source address.
    ///
    /// `MADV_DONTFORK` leaves this owner present but its mapping absent in a
    /// fork child. This transition authenticates the staged descriptor, rejects
    /// the source backing object, and uses `MAP_FIXED_NOREPLACE` so it can never
    /// overwrite an inherited or concurrently installed VMA. Preserving the
    /// exact address keeps every previously validated protocol pointer bound to
    /// the replacement bytes.
    ///
    /// The destination must already contain the complete held canonical ring
    /// image. This method authenticates mapping identity and placement; normal
    /// typed accessors continue to validate the shared-memory header and layout.
    ///
    /// # Errors
    ///
    /// Returns [`HotForkChildMappingInstallError`] when the platform is not
    /// Linux, descriptor identity or length differs, the descriptor aliases the
    /// source, the source address remains occupied, or `mmap` rejects the
    /// exact-address install.
    pub fn install_hot_fork_child_mapping(
        &mut self,
        fd: std::os::fd::BorrowedFd<'_>,
        expected: SetupRegionBackingIdentity,
    ) -> Result<(), HotForkChildMappingInstallError> {
        self.install_hot_fork_child_mapping_inner(fd, expected)
    }

    #[cfg(target_os = "linux")]
    fn install_hot_fork_child_mapping_inner(
        &mut self,
        fd: std::os::fd::BorrowedFd<'_>,
        expected: SetupRegionBackingIdentity,
    ) -> Result<(), HotForkChildMappingInstallError> {
        if expected.length() != self.region_len {
            return Err(HotForkChildMappingInstallError::LengthMismatch {
                source_length: self.region_len,
                destination_length: expected.length(),
            });
        }
        if expected == self.backing_identity {
            return Err(HotForkChildMappingInstallError::SourceAlias);
        }

        let actual = setup_region_backing_identity(fd)
            .map_err(|source| HotForkChildMappingInstallError::Inspect { source })?;
        if actual != expected {
            return Err(HotForkChildMappingInstallError::IdentityMismatch { expected, actual });
        }
        verify_setup_region_shrink_seal(fd)
            .map_err(|source| HotForkChildMappingInstallError::Inspect { source })?;

        // SAFETY: the destination descriptor was authenticated at the exact
        // source geometry. `MAP_FIXED_NOREPLACE` either installs precisely at
        // the retained address or fails without changing an existing VMA.
        let mapped = unsafe {
            libc::mmap(
                self.address as *mut libc::c_void,
                self.len,
                libc::PROT_READ | libc::PROT_WRITE,
                libc::MAP_SHARED | libc::MAP_FIXED_NOREPLACE,
                fd.as_raw_fd(),
                0,
            )
        };
        if mapped == libc::MAP_FAILED {
            let errno = last_os_error();
            return Err(if errno == libc::EEXIST {
                HotForkChildMappingInstallError::AddressOccupied
            } else {
                HotForkChildMappingInstallError::MmapFailed { errno }
            });
        }
        if mapped as usize != self.address {
            // Linux promises exact placement for MAP_FIXED_NOREPLACE. A kernel
            // violation leaves the retained typed-pointer invariant unknowable.
            std::process::abort();
        }

        self.backing_identity = actual;
        // SAFETY: `getpid` has no pointer preconditions and cannot fail.
        self.mapping_process_id = unsafe { libc::getpid() };
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn install_hot_fork_child_mapping_inner(
        &mut self,
        _fd: std::os::fd::BorrowedFd<'_>,
        _expected: SetupRegionBackingIdentity,
    ) -> Result<(), HotForkChildMappingInstallError> {
        Err(HotForkChildMappingInstallError::Unsupported)
    }

    /// Excludes this exact mapping from a future `fork(2)` child.
    ///
    /// The current process retains normal access. Callers must first stop every
    /// producer and consumer, retain the mapping owner until the matching
    /// release, and explicitly install an independently authenticated mapping
    /// in any child that continues execution.
    ///
    /// # Errors
    ///
    /// Returns [`HotForkMappingDispositionError`] when the platform does not
    /// support `MADV_DONTFORK` or the kernel rejects the transition.
    pub fn exclude_from_hot_fork_child(&self) -> Result<(), HotForkMappingDispositionError> {
        self.set_hot_fork_mapping_inheritance(false)
    }

    /// Restores ordinary inheritance for this exact mapping.
    ///
    /// This transition is intended for the retained template parent before
    /// ring producers and consumers reopen.
    ///
    /// # Errors
    ///
    /// Returns [`HotForkMappingDispositionError`] when the platform does not
    /// support `MADV_DOFORK` or the kernel rejects the transition.
    pub fn restore_hot_fork_parent_inheritance(
        &self,
    ) -> Result<(), HotForkMappingDispositionError> {
        self.set_hot_fork_mapping_inheritance(true)
    }

    #[cfg(target_os = "linux")]
    fn set_hot_fork_mapping_inheritance(
        &self,
        inherited: bool,
    ) -> Result<(), HotForkMappingDispositionError> {
        let (advice, operation) = if inherited {
            (libc::MADV_DOFORK, "MADV_DOFORK")
        } else {
            (libc::MADV_DONTFORK, "MADV_DONTFORK")
        };
        let status = {
            // SAFETY: `base_ptr` and `len` identify the live mapping owned by
            // this value. `madvise` changes only kernel inheritance metadata;
            // it neither transfers ownership nor permits access outside the
            // mapped range.
            unsafe { libc::madvise(self.base_ptr().cast::<libc::c_void>(), self.len, advice) }
        };
        if status != 0 {
            return Err(HotForkMappingDispositionError::Madvise {
                operation,
                source: std::io::Error::last_os_error(),
            });
        }
        Ok(())
    }

    #[cfg(not(target_os = "linux"))]
    fn set_hot_fork_mapping_inheritance(
        &self,
        _inherited: bool,
    ) -> Result<(), HotForkMappingDispositionError> {
        Err(HotForkMappingDispositionError::Unsupported)
    }

    /// Captures every queue-backed segment while both ring endpoints are held.
    ///
    /// `maximum_bytes` bounds the complete canonical image, including its
    /// fixed metadata and digest, before any segment allocation. The source
    /// remains held and unchanged after successful capture.
    ///
    /// # Errors
    ///
    /// Returns [`HotForkRingImageError`] when the mapped layout is invalid,
    /// any ring endpoint is open or still active, the image exceeds the caller
    /// bound, or exact bounded retention fails.
    pub fn capture_hot_fork_ring_image(
        &self,
        maximum_bytes: usize,
    ) -> Result<HotForkRingImage, HotForkRingImageError> {
        let before = self
            .hot_fork_ring_io_snapshot()
            .map_err(|source| HotForkRingImageError::RegionAccess { source })?;
        require_quiescent(before)?;
        let layout = self
            .layout()
            .map_err(|source| HotForkRingImageError::RegionAccess {
                source: MappedSetupRegionAccessError::Header { source },
            })?;
        let ranges = ring_image_ranges(layout)?;
        let lengths = ranges.map(|(_offset, length)| {
            usize::try_from(length).map_err(|_error| HotForkRingImageError::LengthOverflow)
        });
        let lengths = lengths.into_iter().collect::<Result<Vec<_>, _>>()?;
        let required = canonical_image_len(lengths.iter().copied())?;
        if required > maximum_bytes {
            return Err(HotForkRingImageError::ImageTooLarge {
                required,
                maximum: maximum_bytes,
            });
        }

        let mut retained = Vec::new();
        retained
            .try_reserve_exact(HOT_FORK_RING_IMAGE_SEGMENT_COUNT)
            .map_err(|_error| HotForkRingImageError::AllocationFailed {
                len: HOT_FORK_RING_IMAGE_SEGMENT_COUNT,
            })?;
        for ((offset, _length), length) in ranges.into_iter().zip(lengths) {
            let local_offset =
                usize::try_from(offset).map_err(|_error| HotForkRingImageError::LengthOverflow)?;
            let end = local_offset
                .checked_add(length)
                .ok_or(HotForkRingImageError::LengthOverflow)?;
            if end > self.len {
                return Err(HotForkRingImageError::InvalidCanonicalImage {
                    reason: "hot-fork-ring-image-source-range",
                });
            }
            let mut bytes = Vec::new();
            bytes
                .try_reserve_exact(length)
                .map_err(|_error| HotForkRingImageError::AllocationFailed { len: length })?;
            let source = {
                // SAFETY: the validated range is inside the live mapping. Both
                // endpoints of every included ring are held and drained, so no
                // conforming producer or consumer can mutate these queue-backed
                // bytes until release. The copy completes before that release.
                unsafe { core::slice::from_raw_parts(self.base_ptr().add(local_offset), length) }
            };
            bytes.extend_from_slice(source);
            retained.push(HotForkRingImageSegment { offset, bytes });
        }
        let segments: [HotForkRingImageSegment; HOT_FORK_RING_IMAGE_SEGMENT_COUNT] = retained
            .try_into()
            .map_err(|_segments| HotForkRingImageError::InvalidCanonicalImage {
                reason: "hot-fork-ring-image-segment-count",
            })?;
        let mut image = HotForkRingImage {
            abi_version: ABI_VERSION,
            region_size: layout.region_size,
            vm_node_count: layout.vm_node_count,
            queue_capacity: layout.queue_capacity,
            ticks_per_ns: layout.ticks_per_ns,
            fault_payload_arena_bytes: layout.fault_payload_arena_bytes,
            segments,
            digest: [0; 32],
        };
        image.digest = image_digest(&image)?;

        let after = self
            .hot_fork_ring_io_snapshot()
            .map_err(|source| HotForkRingImageError::RegionAccess { source })?;
        require_quiescent(after)?;
        if after != before {
            return Err(HotForkRingImageError::InvalidCanonicalImage {
                reason: "hot-fork-ring-image-barrier-changed",
            });
        }
        Ok(image)
    }

    /// Restores one authenticated ring image into an inactive private mapping.
    ///
    /// The destination must have the identical ABI geometry and must already
    /// hold and drain both endpoints of every ring. Restored headers therefore
    /// remain held; callers release them only after the remaining child
    /// resources and host continuation are authenticated.
    ///
    /// # Errors
    ///
    /// Returns [`HotForkRingImageError`] when the image is invalid, source and
    /// destination layouts differ, a destination ring is open or active, or a
    /// restored barrier postcondition is inconsistent.
    pub fn restore_hot_fork_ring_image(
        &mut self,
        image: &HotForkRingImage,
    ) -> Result<(), HotForkRingImageError> {
        let image_layout = image.validate()?;
        let destination_layout =
            self.layout()
                .map_err(|source| HotForkRingImageError::RegionAccess {
                    source: MappedSetupRegionAccessError::Header { source },
                })?;
        if image_layout != destination_layout {
            return Err(HotForkRingImageError::LayoutMismatch);
        }
        let before = self
            .hot_fork_ring_io_snapshot()
            .map_err(|source| HotForkRingImageError::RegionAccess { source })?;
        require_quiescent(before)?;

        for segment in &image.segments {
            let offset = usize::try_from(segment.offset)
                .map_err(|_error| HotForkRingImageError::LengthOverflow)?;
            let end = offset
                .checked_add(segment.bytes.len())
                .ok_or(HotForkRingImageError::LengthOverflow)?;
            if end > self.len {
                return Err(HotForkRingImageError::InvalidCanonicalImage {
                    reason: "hot-fork-ring-image-destination-range",
                });
            }
            // SAFETY: `&mut self` provides exclusive Rust access to the live
            // mapping, the exact range was validated against the destination
            // layout, and the destination is an inactive private mapping whose
            // producer and consumer endpoints are held and drained.
            let destination = unsafe {
                core::slice::from_raw_parts_mut(self.base_ptr().add(offset), segment.bytes.len())
            };
            destination.copy_from_slice(&segment.bytes);
        }
        let after = self
            .hot_fork_ring_io_snapshot()
            .map_err(|source| HotForkRingImageError::RegionAccess { source })?;
        require_quiescent(after)?;
        Ok(())
    }

    /// Computes the canonical ring-image digest and length in place without copying.
    ///
    /// This enforces the same quiescence, layout, ring-header, and size-bound
    /// checks as [`Self::capture_hot_fork_ring_image`] while reading directly
    /// from the live held mapping.
    ///
    /// # Errors
    ///
    /// Returns [`HotForkRingImageError`] when the mapped layout is invalid,
    /// any ring endpoint is open or active, a ring cursor exceeds capacity,
    /// `maximum_bytes` is exceeded, or the barrier changes during hashing.
    pub fn hot_fork_ring_image_summary(
        &self,
        maximum_bytes: usize,
    ) -> Result<HotForkRingImageSummary, HotForkRingImageError> {
        let before = self
            .hot_fork_ring_io_snapshot()
            .map_err(|source| HotForkRingImageError::RegionAccess { source })?;
        require_quiescent(before)?;
        let layout = self
            .layout()
            .map_err(|source| HotForkRingImageError::RegionAccess {
                source: MappedSetupRegionAccessError::Header { source },
            })?;
        let ranges = ring_image_ranges(layout)?;
        let canonical_len = validated_canonical_len(ranges, maximum_bytes)?;
        validate_mapped_ring_headers(self, layout)?;

        let mut hasher = image_digest_hasher(
            ABI_VERSION,
            layout.region_size,
            layout.vm_node_count,
            layout.queue_capacity,
            layout.ticks_per_ns,
            layout.fault_payload_arena_bytes,
        );
        for (offset, length_u64) in ranges {
            let (local_offset, length) = checked_mapped_range(
                offset,
                length_u64,
                self.len,
                "hot-fork-ring-image-source-range",
            )?;
            hasher.update(&offset.to_le_bytes());
            hasher.update(&length_u64.to_le_bytes());
            // SAFETY: the validated range lies inside the live mapping, and
            // every ring endpoint is held and drained until after hashing.
            let source =
                unsafe { core::slice::from_raw_parts(self.base_ptr().add(local_offset), length) };
            hasher.update(source);
        }

        let after = self
            .hot_fork_ring_io_snapshot()
            .map_err(|source| HotForkRingImageError::RegionAccess { source })?;
        require_quiescent(after)?;
        if after != before {
            return Err(HotForkRingImageError::InvalidCanonicalImage {
                reason: "hot-fork-ring-image-barrier-changed",
            });
        }

        Ok(HotForkRingImageSummary {
            digest: *hasher.finalize().as_bytes(),
            canonical_len,
            barrier: after,
        })
    }

    /// Sparsely clones a held source region directly into a fresh zero-filled mapping.
    ///
    /// `destination` MUST be a freshly sized, zero-filled, distinct private
    /// mapping of identical length (for example, a newly `ftruncate`d `memfd`).
    /// This method writes the fresh non-ring setup prefix (`0..ring_hdr_off`),
    /// computes the exact canonical BLAKE3 digest in one pass, copies only
    /// non-zero page-aligned chunks so untouched zero pages remain sparse in
    /// the destination backing, and verifies the resulting layout and held
    /// barriers without heap-allocating the full ring image.
    ///
    /// # Errors
    ///
    /// Returns [`HotForkRingImageError`] when the mappings alias or differ in
    /// length, the source is not quiescent or fails header/cursor validation,
    /// `maximum_bytes` is exceeded, or destination postconditions do not match.
    pub fn clone_hot_fork_ring_image_into_fresh_mapping(
        &self,
        destination: &mut Self,
        maximum_bytes: usize,
    ) -> Result<HotForkRingImageSummary, HotForkRingImageError> {
        if self.address == destination.address
            || self.backing_identity == destination.backing_identity
        {
            return Err(HotForkRingImageError::InvalidCanonicalImage {
                reason: "hot-fork-ring-image-source-alias",
            });
        }
        if self.region_len != destination.region_len || self.len != destination.len {
            return Err(HotForkRingImageError::LayoutMismatch);
        }

        let before = self
            .hot_fork_ring_io_snapshot()
            .map_err(|source| HotForkRingImageError::RegionAccess { source })?;
        require_quiescent(before)?;
        let layout = self
            .layout()
            .map_err(|source| HotForkRingImageError::RegionAccess {
                source: MappedSetupRegionAccessError::Header { source },
            })?;
        let ranges = ring_image_ranges(layout)?;
        let canonical_len = validated_canonical_len(ranges, maximum_bytes)?;
        validate_mapped_ring_headers(self, layout)?;

        write_fresh_setup_prefix(destination, layout)?;

        let mut hasher = image_digest_hasher(
            ABI_VERSION,
            layout.region_size,
            layout.vm_node_count,
            layout.queue_capacity,
            layout.ticks_per_ns,
            layout.fault_payload_arena_bytes,
        );
        for (offset, length_u64) in ranges {
            let (local_offset, length) = checked_mapped_range(
                offset,
                length_u64,
                self.len,
                "hot-fork-ring-image-source-range",
            )?;
            hasher.update(&offset.to_le_bytes());
            hasher.update(&length_u64.to_le_bytes());

            // SAFETY: `self` and `destination` are verified distinct live
            // mappings of identical length, the range is in-bounds for both,
            // every ring in `self` is held and drained, and `&mut destination`
            // provides exclusive Rust access to the fresh private mapping.
            let (source_slice, destination_slice) = unsafe {
                (
                    core::slice::from_raw_parts(self.base_ptr().add(local_offset), length),
                    core::slice::from_raw_parts_mut(
                        destination.base_ptr().add(local_offset),
                        length,
                    ),
                )
            };
            hash_and_sparse_copy_segment(
                &mut hasher,
                local_offset,
                source_slice,
                destination_slice,
            )?;
        }

        let after = self
            .hot_fork_ring_io_snapshot()
            .map_err(|source| HotForkRingImageError::RegionAccess { source })?;
        require_quiescent(after)?;
        if after != before {
            return Err(HotForkRingImageError::InvalidCanonicalImage {
                reason: "hot-fork-ring-image-barrier-changed",
            });
        }

        let destination_layout =
            destination
                .layout()
                .map_err(|source| HotForkRingImageError::RegionAccess {
                    source: MappedSetupRegionAccessError::Header { source },
                })?;
        if destination_layout != layout {
            return Err(HotForkRingImageError::LayoutMismatch);
        }
        let destination_barrier = destination
            .hot_fork_ring_io_snapshot()
            .map_err(|source| HotForkRingImageError::RegionAccess { source })?;
        require_quiescent(destination_barrier)?;
        if destination_barrier != before {
            return Err(HotForkRingImageError::InvalidCanonicalImage {
                reason: "hot-fork-ring-image-destination-barrier",
            });
        }

        Ok(HotForkRingImageSummary {
            digest: *hasher.finalize().as_bytes(),
            canonical_len,
            barrier: destination_barrier,
        })
    }

    /// Sparsely clones a held source region into a fresh mapping, reusing a
    /// verified sparse template when every byte of the live source matches.
    ///
    /// When `cached` is provided and its layout matches, every byte of every
    /// ring segment in `self` is verified against `cached` (exact byte equality
    /// on cached non-zero chunks and all-zero verification on every other page)
    /// while sparsely copying non-zero pages into `destination`. Because every
    /// source byte is verified, matching implies exact BLAKE3 digest equality
    /// without re-running full-region hashing. If `cached` is `None` or even a
    /// single source byte differs, this falls back to a full single-pass BLAKE3
    /// hash and returns an updated template (when non-zero content fits within
    /// the bounded template budget).
    ///
    /// # Errors
    ///
    /// Returns [`HotForkRingImageError`] under the same fail-closed conditions
    /// as [`Self::clone_hot_fork_ring_image_into_fresh_mapping`].
    pub fn clone_hot_fork_ring_image_into_fresh_mapping_with_template(
        &self,
        destination: &mut Self,
        maximum_bytes: usize,
        cached: Option<&HotForkSparseRingTemplate>,
    ) -> Result<(HotForkRingImageSummary, Option<HotForkSparseRingTemplate>), HotForkRingImageError>
    {
        if self.address == destination.address
            || self.backing_identity == destination.backing_identity
        {
            return Err(HotForkRingImageError::InvalidCanonicalImage {
                reason: "hot-fork-ring-image-source-alias",
            });
        }
        if self.region_len != destination.region_len || self.len != destination.len {
            return Err(HotForkRingImageError::LayoutMismatch);
        }

        let before = self
            .hot_fork_ring_io_snapshot()
            .map_err(|source| HotForkRingImageError::RegionAccess { source })?;
        require_quiescent(before)?;
        let layout = self
            .layout()
            .map_err(|source| HotForkRingImageError::RegionAccess {
                source: MappedSetupRegionAccessError::Header { source },
            })?;
        let ranges = ring_image_ranges(layout)?;
        let canonical_len = validated_canonical_len(ranges, maximum_bytes)?;
        validate_mapped_ring_headers(self, layout)?;

        write_fresh_setup_prefix(destination, layout)?;

        if let Some(template) = cached
            && template.layout == layout
            && template.summary.canonical_len == canonical_len
            && verify_and_sparse_copy_from_template(self, destination, ranges, template)?
        {
            let destination_barrier =
                verify_clone_postconditions(self, destination, layout, before)?;
            return Ok((
                HotForkRingImageSummary {
                    digest: template.summary.digest,
                    canonical_len,
                    barrier: destination_barrier,
                },
                None,
            ));
        }

        let mut hasher = image_digest_hasher(
            ABI_VERSION,
            layout.region_size,
            layout.vm_node_count,
            layout.queue_capacity,
            layout.ticks_per_ns,
            layout.fault_payload_arena_bytes,
        );
        let mut recorded_segments: [Vec<SparseRingChunk>; HOT_FORK_RING_IMAGE_SEGMENT_COUNT] =
            core::array::from_fn(|_| Vec::new());
        let mut recorded_bytes = 0_usize;
        let mut record_template = true;

        for ((offset, length_u64), recorded_chunks) in
            ranges.into_iter().zip(recorded_segments.iter_mut())
        {
            let (local_offset, length) = checked_mapped_range(
                offset,
                length_u64,
                self.len,
                "hot-fork-ring-image-source-range",
            )?;
            hasher.update(&offset.to_le_bytes());
            hasher.update(&length_u64.to_le_bytes());

            // SAFETY: `self` and `destination` are verified distinct live
            // mappings of identical length, the range is in-bounds for both,
            // every ring in `self` is held and drained, and `&mut destination`
            // provides exclusive Rust access to the fresh private mapping.
            let (source_slice, destination_slice) = unsafe {
                (
                    core::slice::from_raw_parts(self.base_ptr().add(local_offset), length),
                    core::slice::from_raw_parts_mut(
                        destination.base_ptr().add(local_offset),
                        length,
                    ),
                )
            };
            hash_sparse_copy_and_record_segment(
                &mut hasher,
                local_offset,
                source_slice,
                destination_slice,
                recorded_chunks,
                &mut recorded_bytes,
                &mut record_template,
            )?;
        }

        let destination_barrier = verify_clone_postconditions(self, destination, layout, before)?;
        let summary = HotForkRingImageSummary {
            digest: *hasher.finalize().as_bytes(),
            canonical_len,
            barrier: destination_barrier,
        };
        let template = record_template.then_some(HotForkSparseRingTemplate {
            layout,
            summary,
            segments: recorded_segments,
        });
        Ok((summary, template))
    }

    /// Sparsely restores an authenticated ring image into a fresh zero-filled mapping.
    ///
    /// `self` MUST be a freshly sized, zero-filled private mapping of length
    /// `image.region_size()`. This writes the fresh non-ring setup prefix and
    /// copies only non-zero page-aligned chunks from `image`, preserving sparse
    /// zero pages in the private backing.
    ///
    /// # Errors
    ///
    /// Returns [`HotForkRingImageError`] when `image` fails validation, the
    /// mapping length differs, or post-restore layout/barrier checks fail.
    pub fn restore_hot_fork_ring_image_into_fresh_mapping(
        &mut self,
        image: &HotForkRingImage,
    ) -> Result<MappedRingIoBarrierSnapshot, HotForkRingImageError> {
        let image_layout = image.validate()?;
        if self.region_len != image_layout.region_size {
            return Err(HotForkRingImageError::LayoutMismatch);
        }

        write_fresh_setup_prefix(self, image_layout)?;

        for segment in &image.segments {
            let length_u64 = u64::try_from(segment.bytes.len())
                .map_err(|_error| HotForkRingImageError::LengthOverflow)?;
            let (local_offset, length) = checked_mapped_range(
                segment.offset,
                length_u64,
                self.len,
                "hot-fork-ring-image-destination-range",
            )?;
            // SAFETY: `&mut self` provides exclusive Rust access to the fresh
            // private mapping and the exact range was bounds-checked above.
            let destination = unsafe {
                core::slice::from_raw_parts_mut(self.base_ptr().add(local_offset), length)
            };
            sparse_copy_pages(local_offset, &segment.bytes, destination)?;
        }

        let destination_layout =
            self.layout()
                .map_err(|source| HotForkRingImageError::RegionAccess {
                    source: MappedSetupRegionAccessError::Header { source },
                })?;
        if destination_layout != image_layout {
            return Err(HotForkRingImageError::LayoutMismatch);
        }
        let after = self
            .hot_fork_ring_io_snapshot()
            .map_err(|source| HotForkRingImageError::RegionAccess { source })?;
        require_quiescent(after)?;
        Ok(after)
    }

    /// Holds producer and consumer admission for every validated ring.
    ///
    /// # Errors
    ///
    /// Returns [`MappedSetupRegionAccessError`] when the live header or a ring
    /// segment no longer matches the mapped region's validated ABI geometry.
    pub fn hold_hot_fork_ring_io(
        &self,
    ) -> Result<MappedRingIoBarrierSnapshot, MappedSetupRegionAccessError> {
        self.apply_ring_io_barrier(BarrierAction::Hold)
    }

    /// Observes producer and consumer admission for every validated ring.
    ///
    /// # Errors
    ///
    /// Returns [`MappedSetupRegionAccessError`] when the live header or a ring
    /// segment no longer matches the mapped region's validated ABI geometry.
    pub fn hot_fork_ring_io_snapshot(
        &self,
    ) -> Result<MappedRingIoBarrierSnapshot, MappedSetupRegionAccessError> {
        self.apply_ring_io_barrier(BarrierAction::Query)
    }

    /// Releases consumer and producer admission for every validated ring.
    ///
    /// # Errors
    ///
    /// Returns [`MappedSetupRegionAccessError`] when the live header or a ring
    /// segment no longer matches the mapped region's validated ABI geometry.
    pub fn release_hot_fork_ring_io(
        &self,
    ) -> Result<MappedRingIoBarrierSnapshot, MappedSetupRegionAccessError> {
        self.apply_ring_io_barrier(BarrierAction::Release)
    }

    fn apply_ring_io_barrier(
        &self,
        action: BarrierAction,
    ) -> Result<MappedRingIoBarrierSnapshot, MappedSetupRegionAccessError> {
        let layout = self
            .layout()
            .map_err(|source| MappedSetupRegionAccessError::Header { source })?;
        let segments = ring_header_segments(layout);

        // Validate the complete geometry before mutating the first barrier so
        // malformed shared header bytes cannot leave a partially held region.
        for &(segment, count, base) in &segments {
            if count != 0 {
                mapped_segment_offset(
                    segment,
                    count - 1,
                    base,
                    RING_HEADER_SIZE,
                    RING_HEADER_ALIGN,
                    self.len,
                )?;
            }
        }

        let mut ring_count = 0_u64;
        let mut held_rings = 0_u64;
        let mut producers_in_flight = 0_u64;
        let mut consumers_in_flight = 0_u64;
        for &(segment, count, base) in &segments {
            for index in 0..count {
                let offset = mapped_segment_offset(
                    segment,
                    index,
                    base,
                    RING_HEADER_SIZE,
                    RING_HEADER_ALIGN,
                    self.len,
                )?;
                // SAFETY: the complete segment geometry was validated before
                // any mutation and this immutable borrow uses only atomics.
                let ring = unsafe { &*self.base_ptr().add(offset).cast::<RingHeader>() };
                let (producer, consumer) = match action {
                    BarrierAction::Hold => (
                        ring.hold_hot_fork_producers(),
                        ring.hold_hot_fork_consumers(),
                    ),
                    BarrierAction::Query => (
                        ring.producer_barrier_snapshot(),
                        ring.consumer_barrier_snapshot(),
                    ),
                    BarrierAction::Release => {
                        // Reopen consumers first so already-queued content can
                        // drain before producers publish new entries.
                        let consumer = ring.release_hot_fork_consumers();
                        let producer = ring.release_hot_fork_producers();
                        (producer, consumer)
                    }
                };
                ring_count += 1;
                held_rings += u64::from(producer.held() && consumer.held());
                producers_in_flight = producers_in_flight
                    .checked_add(producer.in_flight())
                    .unwrap_or_else(|| std::process::abort());
                consumers_in_flight = consumers_in_flight
                    .checked_add(consumer.in_flight())
                    .unwrap_or_else(|| std::process::abort());
            }
        }

        Ok(MappedRingIoBarrierSnapshot {
            ring_count,
            held_rings,
            producers_in_flight,
            consumers_in_flight,
        })
    }
}

fn require_quiescent(snapshot: MappedRingIoBarrierSnapshot) -> Result<(), HotForkRingImageError> {
    if snapshot.quiescent() {
        return Ok(());
    }
    Err(HotForkRingImageError::BarrierNotQuiescent {
        ring_count: snapshot.ring_count(),
        held_rings: snapshot.held_rings(),
        producers_in_flight: snapshot.producers_in_flight(),
        consumers_in_flight: snapshot.consumers_in_flight(),
    })
}

fn validated_canonical_len(
    ranges: [(u64, u64); HOT_FORK_RING_IMAGE_SEGMENT_COUNT],
    maximum_bytes: usize,
) -> Result<usize, HotForkRingImageError> {
    let mut lengths = [0_usize; HOT_FORK_RING_IMAGE_SEGMENT_COUNT];
    for (slot, (_offset, length)) in lengths.iter_mut().zip(ranges) {
        *slot = usize::try_from(length).map_err(|_error| HotForkRingImageError::LengthOverflow)?;
    }
    let required = canonical_image_len(lengths)?;
    if required > maximum_bytes {
        return Err(HotForkRingImageError::ImageTooLarge {
            required,
            maximum: maximum_bytes,
        });
    }
    Ok(required)
}

fn checked_mapped_range(
    offset: u64,
    length: u64,
    mapped_len: usize,
    reason: &'static str,
) -> Result<(usize, usize), HotForkRingImageError> {
    let local_offset =
        usize::try_from(offset).map_err(|_error| HotForkRingImageError::LengthOverflow)?;
    let byte_len =
        usize::try_from(length).map_err(|_error| HotForkRingImageError::LengthOverflow)?;
    let end = local_offset
        .checked_add(byte_len)
        .ok_or(HotForkRingImageError::LengthOverflow)?;
    if end > mapped_len {
        return Err(HotForkRingImageError::InvalidCanonicalImage { reason });
    }
    Ok((local_offset, byte_len))
}

fn validate_mapped_ring_headers(
    region: &MappedSetupRegion,
    layout: RegionLayout,
) -> Result<(), HotForkRingImageError> {
    for (segment, count, base, capacity) in ring_image_header_segments(layout) {
        for index in 0..count {
            let offset = mapped_segment_offset(
                segment,
                index,
                base,
                RING_HEADER_SIZE,
                RING_HEADER_ALIGN,
                region.len,
            )
            .map_err(|source| HotForkRingImageError::RegionAccess { source })?;
            // SAFETY: the ring-header offset and alignment were validated
            // against `region.len`, and all reads use atomic accessors.
            let ring = unsafe { &*region.base_ptr().add(offset).cast::<RingHeader>() };
            if ring.consumer_state_raw() != HOT_FORK_RING_IMAGE_HELD_STATE
                || ring.producer_state_raw() != HOT_FORK_RING_IMAGE_HELD_STATE
            {
                return Err(HotForkRingImageError::InvalidCanonicalImage {
                    reason: "hot-fork-ring-image-open-or-active-header",
                });
            }
            let read = ring.read_index();
            let write = ring.write_index();
            if write.wrapping_sub(read) > u64::from(capacity) {
                return Err(HotForkRingImageError::InvalidCanonicalImage {
                    reason: "hot-fork-ring-image-cursor-capacity",
                });
            }
        }
    }
    Ok(())
}

fn write_fresh_setup_prefix(
    destination: &mut MappedSetupRegion,
    layout: RegionLayout,
) -> Result<(), HotForkRingImageError> {
    let prefix = layout.setup_region_prefix_bytes().map_err(|_source| {
        HotForkRingImageError::InvalidCanonicalImage {
            reason: "hot-fork-ring-image-prefix",
        }
    })?;
    if prefix.len() > destination.len {
        return Err(HotForkRingImageError::InvalidCanonicalImage {
            reason: "hot-fork-ring-image-prefix",
        });
    }
    // SAFETY: `&mut destination` provides exclusive Rust access to the fresh
    // private mapping and `prefix.len() <= destination.len` was checked above.
    let target = unsafe { core::slice::from_raw_parts_mut(destination.base_ptr(), prefix.len()) };
    target.copy_from_slice(&prefix);
    Ok(())
}

fn verify_clone_postconditions(
    source: &MappedSetupRegion,
    destination: &MappedSetupRegion,
    layout: RegionLayout,
    before: MappedRingIoBarrierSnapshot,
) -> Result<MappedRingIoBarrierSnapshot, HotForkRingImageError> {
    let after = source
        .hot_fork_ring_io_snapshot()
        .map_err(|source| HotForkRingImageError::RegionAccess { source })?;
    require_quiescent(after)?;
    if after != before {
        return Err(HotForkRingImageError::InvalidCanonicalImage {
            reason: "hot-fork-ring-image-barrier-changed",
        });
    }

    let destination_layout =
        destination
            .layout()
            .map_err(|source| HotForkRingImageError::RegionAccess {
                source: MappedSetupRegionAccessError::Header { source },
            })?;
    if destination_layout != layout {
        return Err(HotForkRingImageError::LayoutMismatch);
    }
    let destination_barrier = destination
        .hot_fork_ring_io_snapshot()
        .map_err(|source| HotForkRingImageError::RegionAccess { source })?;
    require_quiescent(destination_barrier)?;
    if destination_barrier != before {
        return Err(HotForkRingImageError::InvalidCanonicalImage {
            reason: "hot-fork-ring-image-destination-barrier",
        });
    }
    Ok(destination_barrier)
}

fn verify_and_sparse_copy_from_template(
    source: &MappedSetupRegion,
    destination: &mut MappedSetupRegion,
    ranges: [(u64, u64); HOT_FORK_RING_IMAGE_SEGMENT_COUNT],
    template: &HotForkSparseRingTemplate,
) -> Result<bool, HotForkRingImageError> {
    for ((offset, length_u64), expected_chunks) in ranges.into_iter().zip(&template.segments) {
        let (local_offset, length) = checked_mapped_range(
            offset,
            length_u64,
            source.len,
            "hot-fork-ring-image-source-range",
        )?;
        // SAFETY: `source` and `destination` are verified distinct live
        // mappings of identical length, the range is in-bounds for both,
        // every ring in `source` is held and drained, and `&mut destination`
        // provides exclusive Rust access to the fresh private mapping.
        let (source_slice, destination_slice) = unsafe {
            (
                core::slice::from_raw_parts(source.base_ptr().add(local_offset), length),
                core::slice::from_raw_parts_mut(destination.base_ptr().add(local_offset), length),
            )
        };

        let mut expected_iter = expected_chunks.iter().peekable();
        let mut cursor = 0_usize;
        while cursor < source_slice.len() {
            let page_rem =
                SPARSE_COPY_PAGE_BYTES - ((local_offset + cursor) % SPARSE_COPY_PAGE_BYTES);
            let chunk_len = page_rem.min(source_slice.len() - cursor);
            let src_chunk = &source_slice[cursor..cursor + chunk_len];

            if let Some(expected) = expected_iter.peek()
                && expected.offset == cursor
            {
                if expected.bytes.len() != chunk_len || expected.bytes.as_ref() != src_chunk {
                    return Ok(false);
                }
                let dst_chunk = &mut destination_slice[cursor..cursor + chunk_len];
                dst_chunk.copy_from_slice(src_chunk);
                if dst_chunk != src_chunk {
                    return Err(HotForkRingImageError::InvalidCanonicalImage {
                        reason: "hot-fork-ring-image-copy-mismatch",
                    });
                }
                let _ = expected_iter.next();
            } else if !slice_is_all_zero(src_chunk) {
                return Ok(false);
            }
            cursor += chunk_len;
        }
        if expected_iter.peek().is_some() {
            return Ok(false);
        }
    }
    Ok(true)
}

fn hash_sparse_copy_and_record_segment(
    hasher: &mut blake3::Hasher,
    segment_base_offset: usize,
    source: &[u8],
    destination: &mut [u8],
    recorded_chunks: &mut Vec<SparseRingChunk>,
    recorded_bytes: &mut usize,
    record_template: &mut bool,
) -> Result<(), HotForkRingImageError> {
    let mut pos = 0_usize;
    while pos < source.len() {
        let remaining = source.len() - pos;
        let block_len = if remaining <= DIGEST_SUPERBLOCK_BYTES {
            remaining
        } else {
            let abs_target = (segment_base_offset + pos + DIGEST_SUPERBLOCK_BYTES)
                & !(SPARSE_COPY_PAGE_BYTES - 1);
            abs_target - (segment_base_offset + pos)
        };
        let block_end = pos + block_len;
        let src_block = &source[pos..block_end];
        let dst_block = &mut destination[pos..block_end];

        hasher.update(src_block);

        let mut cursor = 0_usize;
        while cursor < src_block.len() {
            let seg_cursor = pos + cursor;
            let page_rem = SPARSE_COPY_PAGE_BYTES
                - ((segment_base_offset + seg_cursor) % SPARSE_COPY_PAGE_BYTES);
            let chunk_len = page_rem.min(src_block.len() - cursor);
            let src_chunk = &src_block[cursor..cursor + chunk_len];
            if !slice_is_all_zero(src_chunk) {
                let dst_chunk = &mut dst_block[cursor..cursor + chunk_len];
                dst_chunk.copy_from_slice(src_chunk);
                if dst_chunk != src_chunk {
                    return Err(HotForkRingImageError::InvalidCanonicalImage {
                        reason: "hot-fork-ring-image-copy-mismatch",
                    });
                }
                if *record_template {
                    match recorded_bytes.checked_add(chunk_len) {
                        Some(next) if next <= MAX_SPARSE_TEMPLATE_BYTES => {
                            *recorded_bytes = next;
                            recorded_chunks.push(SparseRingChunk {
                                offset: seg_cursor,
                                bytes: src_chunk.to_vec().into_boxed_slice(),
                            });
                        }
                        _ => {
                            *record_template = false;
                            recorded_chunks.clear();
                        }
                    }
                }
            }
            cursor += chunk_len;
        }
        pos = block_end;
    }
    Ok(())
}

fn hash_and_sparse_copy_segment(
    hasher: &mut blake3::Hasher,
    segment_base_offset: usize,
    source: &[u8],
    destination: &mut [u8],
) -> Result<(), HotForkRingImageError> {
    // Feed 64 KiB page-aligned superblocks to BLAKE3 so multi-chunk SIMD stays
    // saturated while keeping the immediately scanned pages warm in cache.
    let mut pos = 0_usize;
    while pos < source.len() {
        let remaining = source.len() - pos;
        let block_len = if remaining <= DIGEST_SUPERBLOCK_BYTES {
            remaining
        } else {
            let abs_target = (segment_base_offset + pos + DIGEST_SUPERBLOCK_BYTES)
                & !(SPARSE_COPY_PAGE_BYTES - 1);
            abs_target - (segment_base_offset + pos)
        };
        let block_end = pos + block_len;
        let src_block = &source[pos..block_end];
        let dst_block = &mut destination[pos..block_end];

        hasher.update(src_block);
        sparse_copy_pages(segment_base_offset + pos, src_block, dst_block)?;
        pos = block_end;
    }
    Ok(())
}

fn sparse_copy_pages(
    base_offset: usize,
    source: &[u8],
    destination: &mut [u8],
) -> Result<(), HotForkRingImageError> {
    let mut cursor = 0_usize;
    while cursor < source.len() {
        let page_rem = SPARSE_COPY_PAGE_BYTES - ((base_offset + cursor) % SPARSE_COPY_PAGE_BYTES);
        let chunk_len = page_rem.min(source.len() - cursor);
        let src_chunk = &source[cursor..cursor + chunk_len];
        if !slice_is_all_zero(src_chunk) {
            let dst_chunk = &mut destination[cursor..cursor + chunk_len];
            dst_chunk.copy_from_slice(src_chunk);
            if dst_chunk != src_chunk {
                return Err(HotForkRingImageError::InvalidCanonicalImage {
                    reason: "hot-fork-ring-image-copy-mismatch",
                });
            }
        }
        cursor += chunk_len;
    }
    Ok(())
}

fn slice_is_all_zero(bytes: &[u8]) -> bool {
    let mut lines = bytes.chunks_exact(64);
    for line in lines.by_ref() {
        let mut acc = 0_u64;
        for word in line.chunks_exact(8) {
            acc |= u64::from_ne_bytes([
                word[0], word[1], word[2], word[3], word[4], word[5], word[6], word[7],
            ]);
        }
        if acc != 0 {
            return false;
        }
    }
    lines.remainder().iter().all(|&byte| byte == 0)
}

type RingHeaderSegment = (&'static str, u32, u64);

const fn ring_header_segments(layout: RegionLayout) -> [RingHeaderSegment; 9] {
    [
        (
            "directed ring header",
            layout.ring_count,
            layout.ring_hdr_off,
        ),
        (
            "coverage ring header",
            layout.coverage_ring_count,
            layout.coverage_ring_hdr_off,
        ),
        (
            "white-box marker ring header",
            layout.whitebox_marker_ring_count,
            layout.whitebox_marker_ring_hdr_off,
        ),
        (
            "fault command ring header",
            layout.fault_command_ring_count,
            layout.fault_command_ring_hdr_off,
        ),
        (
            "fault result ring header",
            layout.fault_result_ring_count,
            layout.fault_result_ring_hdr_off,
        ),
        (
            "fault event ring header",
            layout.fault_event_ring_count,
            layout.fault_event_ring_hdr_off,
        ),
        (
            "guest introspection ring header",
            layout.guest_introspection_ring_count,
            layout.guest_introspection_ring_hdr_off,
        ),
        (
            "accelerator ring header",
            layout.accelerator_ring_count,
            layout.accelerator_ring_hdr_off,
        ),
        (
            "selectable reply ring header",
            layout.selectable_reply_ring_count,
            layout.selectable_reply_ring_hdr_off,
        ),
    ]
}

type RingImageHeaderSegment = (&'static str, u32, u64, u32);

const fn ring_image_header_segments(layout: RegionLayout) -> [RingImageHeaderSegment; 9] {
    [
        (
            "directed ring header",
            layout.ring_count,
            layout.ring_hdr_off,
            layout.queue_capacity,
        ),
        (
            "coverage ring header",
            layout.coverage_ring_count,
            layout.coverage_ring_hdr_off,
            layout.coverage_queue_capacity,
        ),
        (
            "white-box marker ring header",
            layout.whitebox_marker_ring_count,
            layout.whitebox_marker_ring_hdr_off,
            layout.whitebox_marker_queue_capacity,
        ),
        (
            "fault command ring header",
            layout.fault_command_ring_count,
            layout.fault_command_ring_hdr_off,
            layout.fault_command_queue_capacity,
        ),
        (
            "fault result ring header",
            layout.fault_result_ring_count,
            layout.fault_result_ring_hdr_off,
            layout.fault_result_queue_capacity,
        ),
        (
            "fault event ring header",
            layout.fault_event_ring_count,
            layout.fault_event_ring_hdr_off,
            layout.fault_event_queue_capacity,
        ),
        (
            "guest introspection ring header",
            layout.guest_introspection_ring_count,
            layout.guest_introspection_ring_hdr_off,
            layout.guest_introspection_queue_capacity,
        ),
        (
            "accelerator ring header",
            layout.accelerator_ring_count,
            layout.accelerator_ring_hdr_off,
            layout.accelerator_queue_capacity,
        ),
        (
            "selectable reply ring header",
            layout.selectable_reply_ring_count,
            layout.selectable_reply_ring_hdr_off,
            layout.selectable_reply_queue_capacity,
        ),
    ]
}

//! Persistent chunked vector with O(1) cloning and amortized O(1) appends.
//!
//! `SingleScheduler` and its `EventLog` maintain append-heavy tables that grow
//! with the number of executed quanta (`ceiling_publications`,
//! `rendezvous_records`, `segment_dependencies`, `scheduler_entries`,
//! `open_tail`). Speculative preparation and rollback clone `SingleScheduler`
//! while keeping the prior snapshot alive; a plain `Vec<T>` or `Arc<Vec<T>>`
//! with `Arc::make_mut` would copy O(q) elements on every round.
//!
//! [`ChunkedVec`] stores immutable full chunks of fixed width `CHUNK_SIZE`
//! behind shared `Arc` handles plus a small active tail (`< CHUNK_SIZE`).
//! Cloning copies only two `Arc` pointers (strictly O(1)); appending clones at
//! most `CHUNK_SIZE - 1` tail elements on the first mutation after a clone, and
//! flushes a frozen chunk once every `CHUNK_SIZE` appends. Contiguous slice
//! access (`as_slice`) is zero-copy while only the tail is populated and
//! lazily materialized into a `OnceLock` cache for read-only callers such as
//! checkpoints and tests.

use std::fmt;
use std::hash::{Hash, Hasher};
use std::iter::FusedIterator;
use std::sync::{Arc, OnceLock};

/// Default number of elements stored in each frozen chunk.
pub(crate) const DEFAULT_CHUNK_SIZE: usize = 128;

/// Persistent append-optimized vector with O(1) [`Clone`] and lazy `&[T]` view.
pub(crate) struct ChunkedVec<T, const CHUNK_SIZE: usize = DEFAULT_CHUNK_SIZE> {
    chunks: Arc<Vec<Arc<Vec<T>>>>,
    tail: Arc<Vec<T>>,
    len: usize,
    // Materialized only when a caller requests a contiguous `&[T]` across
    // multiple chunks, and cleared on any mutation. Never shared across clones.
    flat_cache: OnceLock<Vec<T>>,
}

impl<T, const CHUNK_SIZE: usize> ChunkedVec<T, CHUNK_SIZE> {
    /// Creates an empty chunked vector.
    #[must_use]
    pub(crate) fn new() -> Self {
        Self {
            chunks: Arc::new(Vec::new()),
            tail: Arc::new(Vec::new()),
            len: 0,
            flat_cache: OnceLock::new(),
        }
    }

    /// Returns the total number of elements.
    #[must_use]
    pub(crate) const fn len(&self) -> usize {
        self.len
    }

    /// Returns whether the vector contains no elements.
    #[must_use]
    pub(crate) const fn is_empty(&self) -> bool {
        self.len == 0
    }

    /// Removes all elements and releases shared chunk references.
    pub(crate) fn clear(&mut self) {
        self.flat_cache.take();
        self.chunks = Arc::new(Vec::new());
        self.tail = Arc::new(Vec::new());
        self.len = 0;
    }

    /// Returns a reference to the element at `index`, if in bounds.
    #[must_use]
    pub(crate) fn get(&self, index: usize) -> Option<&T> {
        if index >= self.len {
            return None;
        }
        let chunk_size = CHUNK_SIZE.max(1);
        let chunk_index = index / chunk_size;
        let offset = index % chunk_size;
        if let Some(chunk) = self.chunks.get(chunk_index) {
            chunk.get(offset)
        } else if chunk_index == self.chunks.len() {
            self.tail.get(offset)
        } else {
            None
        }
    }

    /// Returns a reference to the first element, if non-empty.
    #[must_use]
    pub(crate) fn first(&self) -> Option<&T> {
        self.chunks
            .first()
            .and_then(|chunk| chunk.first())
            .or_else(|| self.tail.first())
    }

    /// Returns a reference to the last element, if non-empty.
    #[must_use]
    pub(crate) fn last(&self) -> Option<&T> {
        self.tail
            .last()
            .or_else(|| self.chunks.last().and_then(|chunk| chunk.last()))
    }

    /// Iterates over all elements in logical order without materializing a flat buffer.
    pub(crate) fn iter(&self) -> ChunkedVecIter<'_, T> {
        ChunkedVecIter {
            chunks: self.chunks.iter(),
            front: [].iter(),
            back: self.tail.iter(),
            remaining: self.len,
        }
    }

    /// Iterates over elements starting at `start` in logical order in O(1) setup time.
    pub(crate) fn iter_from(&self, start: usize) -> ChunkedVecIter<'_, T> {
        if start >= self.len {
            return ChunkedVecIter {
                chunks: [].iter(),
                front: [].iter(),
                back: [].iter(),
                remaining: 0,
            };
        }
        let chunk_size = CHUNK_SIZE.max(1);
        let chunk_index = start / chunk_size;
        let offset = start % chunk_size;
        let remaining = self.len - start;
        if let Some(chunk) = self.chunks.get(chunk_index) {
            ChunkedVecIter {
                chunks: self.chunks[chunk_index + 1..].iter(),
                front: chunk[offset..].iter(),
                back: self.tail.iter(),
                remaining,
            }
        } else {
            ChunkedVecIter {
                chunks: [].iter(),
                front: [].iter(),
                back: self.tail[offset..].iter(),
                remaining,
            }
        }
    }
}

/// Zero-allocation double-ended iterator over a [`ChunkedVec`] or a borrowed slice.
pub(crate) struct ChunkedVecIter<'a, T> {
    chunks: std::slice::Iter<'a, Arc<Vec<T>>>,
    front: std::slice::Iter<'a, T>,
    back: std::slice::Iter<'a, T>,
    remaining: usize,
}

impl<'a, T> ChunkedVecIter<'a, T> {
    /// Builds an iterator over a contiguous slice without allocating.
    #[must_use]
    pub(crate) fn from_slice(slice: &'a [T]) -> Self {
        Self {
            chunks: [].iter(),
            front: slice.iter(),
            back: [].iter(),
            remaining: slice.len(),
        }
    }
}

impl<T> Clone for ChunkedVecIter<'_, T> {
    fn clone(&self) -> Self {
        Self {
            chunks: self.chunks.clone(),
            front: self.front.clone(),
            back: self.back.clone(),
            remaining: self.remaining,
        }
    }
}

impl<'a, T> Iterator for ChunkedVecIter<'a, T> {
    type Item = &'a T;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some(item) = self.front.next() {
            self.remaining = self.remaining.saturating_sub(1);
            return Some(item);
        }
        for chunk in self.chunks.by_ref() {
            self.front = chunk.iter();
            if let Some(item) = self.front.next() {
                self.remaining = self.remaining.saturating_sub(1);
                return Some(item);
            }
        }
        let item = self.back.next()?;
        self.remaining = self.remaining.saturating_sub(1);
        Some(item)
    }

    fn size_hint(&self) -> (usize, Option<usize>) {
        (self.remaining, Some(self.remaining))
    }
}

impl<'a, T> DoubleEndedIterator for ChunkedVecIter<'a, T> {
    fn next_back(&mut self) -> Option<Self::Item> {
        if let Some(item) = self.back.next_back() {
            self.remaining = self.remaining.saturating_sub(1);
            return Some(item);
        }
        while let Some(chunk) = self.chunks.next_back() {
            self.back = chunk.iter();
            if let Some(item) = self.back.next_back() {
                self.remaining = self.remaining.saturating_sub(1);
                return Some(item);
            }
        }
        let item = self.front.next_back()?;
        self.remaining = self.remaining.saturating_sub(1);
        Some(item)
    }
}

impl<T> ExactSizeIterator for ChunkedVecIter<'_, T> {
    fn len(&self) -> usize {
        self.remaining
    }
}

impl<T> FusedIterator for ChunkedVecIter<'_, T> {}

impl<T: Clone, const CHUNK_SIZE: usize> ChunkedVec<T, CHUNK_SIZE> {
    /// Builds a chunked vector from an existing `Vec<T>`, partitioning full chunks.
    #[must_use]
    pub(crate) fn from_vec(values: Vec<T>) -> Self {
        let len = values.len();
        let chunk_size = CHUNK_SIZE.max(1);
        if len < chunk_size {
            return Self {
                chunks: Arc::new(Vec::new()),
                tail: Arc::new(values),
                len,
                flat_cache: OnceLock::new(),
            };
        }

        let mut chunks = Vec::with_capacity(len / chunk_size);
        let mut iter = values.into_iter();
        let mut remaining = len;
        while remaining >= chunk_size {
            let chunk = iter.by_ref().take(chunk_size).collect::<Vec<_>>();
            chunks.push(Arc::new(chunk));
            remaining -= chunk_size;
        }
        let tail = iter.collect::<Vec<_>>();
        Self {
            chunks: Arc::new(chunks),
            tail: Arc::new(tail),
            len,
            flat_cache: OnceLock::new(),
        }
    }

    /// Appends one element in amortized O(1) time even when clones are live.
    pub(crate) fn push(&mut self, value: T) {
        self.flat_cache.take();
        let chunk_size = CHUNK_SIZE.max(1);
        let tail = Arc::make_mut(&mut self.tail);
        tail.push(value);
        self.len += 1;
        if tail.len() >= chunk_size {
            let full = std::mem::replace(&mut self.tail, Arc::new(Vec::new()));
            Arc::make_mut(&mut self.chunks).push(full);
        }
    }

    /// Returns a mutable reference to the element at `index`, copying only its chunk if shared.
    #[must_use]
    pub(crate) fn get_mut(&mut self, index: usize) -> Option<&mut T> {
        if index >= self.len {
            return None;
        }
        self.flat_cache.take();
        let chunk_size = CHUNK_SIZE.max(1);
        let chunk_index = index / chunk_size;
        let offset = index % chunk_size;
        if chunk_index < self.chunks.len() {
            let chunks = Arc::make_mut(&mut self.chunks);
            let chunk = Arc::make_mut(chunks.get_mut(chunk_index)?);
            chunk.get_mut(offset)
        } else if chunk_index == self.chunks.len() {
            Arc::make_mut(&mut self.tail).get_mut(offset)
        } else {
            None
        }
    }

    /// Returns a contiguous slice view over all elements.
    ///
    /// When all elements fit in the tail (`chunks.is_empty()`), this borrows the
    /// tail directly with zero allocation. Otherwise it materializes a flat copy
    /// once into `flat_cache` and reuses it until the next mutation.
    #[must_use]
    pub(crate) fn as_slice(&self) -> &[T] {
        if self.chunks.is_empty() {
            return self.tail.as_slice();
        }
        self.flat_cache
            .get_or_init(|| self.materialize_vec())
            .as_slice()
    }

    /// Copies all elements into an owned `Vec<T>`.
    #[must_use]
    pub(crate) fn to_vec(&self) -> Vec<T> {
        if let Some(cached) = self.flat_cache.get() {
            return cached.clone();
        }
        self.materialize_vec()
    }

    /// Returns a chunked vector containing the first `len` elements, sharing
    /// full prefix chunks via `Arc::clone`.
    #[must_use]
    pub(crate) fn prefix(&self, len: usize) -> Self {
        let len = len.min(self.len);
        if len == self.len {
            return self.clone();
        }
        if len == 0 {
            return Self::new();
        }
        let chunk_size = CHUNK_SIZE.max(1);
        let full_chunks = len / chunk_size;
        let remainder = len % chunk_size;
        let chunks = self.chunks[..full_chunks].to_vec();
        let tail = if remainder == 0 {
            Vec::new()
        } else if full_chunks < self.chunks.len() {
            self.chunks[full_chunks][..remainder].to_vec()
        } else {
            self.tail[..remainder].to_vec()
        };
        Self {
            chunks: Arc::new(chunks),
            tail: Arc::new(tail),
            len,
            flat_cache: OnceLock::new(),
        }
    }

    fn materialize_vec(&self) -> Vec<T> {
        let mut flat = Vec::with_capacity(self.len);
        for chunk in self.chunks.iter() {
            flat.extend_from_slice(chunk);
        }
        flat.extend_from_slice(&self.tail);
        flat
    }
}

impl<T, const CHUNK_SIZE: usize> Clone for ChunkedVec<T, CHUNK_SIZE> {
    fn clone(&self) -> Self {
        Self {
            chunks: Arc::clone(&self.chunks),
            tail: Arc::clone(&self.tail),
            len: self.len,
            flat_cache: OnceLock::new(),
        }
    }
}

impl<T, const CHUNK_SIZE: usize> Default for ChunkedVec<T, CHUNK_SIZE> {
    fn default() -> Self {
        Self::new()
    }
}

impl<T: Clone, const CHUNK_SIZE: usize> From<Vec<T>> for ChunkedVec<T, CHUNK_SIZE> {
    fn from(values: Vec<T>) -> Self {
        Self::from_vec(values)
    }
}

impl<T: Clone, const CHUNK_SIZE: usize> Extend<T> for ChunkedVec<T, CHUNK_SIZE> {
    fn extend<I: IntoIterator<Item = T>>(&mut self, iter: I) {
        for item in iter {
            self.push(item);
        }
    }
}

impl<T: fmt::Debug, const CHUNK_SIZE: usize> fmt::Debug for ChunkedVec<T, CHUNK_SIZE> {
    fn fmt(&self, formatter: &mut fmt::Formatter<'_>) -> fmt::Result {
        formatter.debug_list().entries(self.iter()).finish()
    }
}

impl<T: PartialEq, const CHUNK_SIZE: usize> PartialEq for ChunkedVec<T, CHUNK_SIZE> {
    fn eq(&self, other: &Self) -> bool {
        if self.len != other.len {
            return false;
        }
        if Arc::ptr_eq(&self.chunks, &other.chunks) && Arc::ptr_eq(&self.tail, &other.tail) {
            return true;
        }
        self.iter().eq(other.iter())
    }
}

impl<T: Eq, const CHUNK_SIZE: usize> Eq for ChunkedVec<T, CHUNK_SIZE> {}

impl<T: Hash, const CHUNK_SIZE: usize> Hash for ChunkedVec<T, CHUNK_SIZE> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write_usize(self.len);
        for item in self.iter() {
            item.hash(state);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn clone_isolation_across_chunk_boundaries_and_mutations() {
        let mut original = ChunkedVec::<u64, 4>::new();
        for value in 0..10 {
            original.push(value);
        }
        assert_eq!(original.len(), 10);
        assert_eq!(original.first(), Some(&0));
        assert_eq!(original.last(), Some(&9));
        assert_eq!(original.as_slice(), &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);

        let mut forked = original.clone();
        forked.push(10);
        forked.push(11);
        forked.push(12);
        if let Some(slot) = forked.get_mut(2) {
            *slot = 200;
        }
        if let Some(slot) = forked.get_mut(11) {
            *slot = 1100;
        }

        // Original remains completely unchanged, including its materialized slice.
        assert_eq!(original.len(), 10);
        assert_eq!(original.as_slice(), &[0, 1, 2, 3, 4, 5, 6, 7, 8, 9]);
        assert_eq!(original.get(2), Some(&2));
        assert_eq!(original.get(10), None);

        // Fork reflects every append and chunk/tail mutation and invalidates cache.
        assert_eq!(forked.len(), 13);
        assert_eq!(
            forked.as_slice(),
            &[0, 1, 200, 3, 4, 5, 6, 7, 8, 9, 10, 1100, 12]
        );
        assert_ne!(original, forked);

        forked.clear();
        assert!(forked.is_empty());
        assert!(forked.as_slice().is_empty());
        assert_eq!(original.len(), 10);
    }

    #[test]
    fn from_vec_round_trips_exact_chunk_and_tail_boundaries() {
        for count in [0_usize, 1, 3, 4, 5, 8, 9, 17] {
            let expected = (0..count).collect::<Vec<_>>();
            let chunked = ChunkedVec::<usize, 4>::from_vec(expected.clone());
            assert_eq!(chunked.len(), count);
            assert_eq!(chunked.as_slice(), expected.as_slice());
            assert_eq!(chunked.to_vec(), expected);
            assert_eq!(chunked.iter().copied().collect::<Vec<_>>(), expected);
            assert_eq!(
                chunked.iter().rev().copied().collect::<Vec<_>>(),
                expected.iter().rev().copied().collect::<Vec<_>>()
            );
            assert_eq!(chunked.first(), expected.first());
            assert_eq!(chunked.last(), expected.last());
        }
    }

    #[test]
    fn iterator_supports_interleaved_front_back_exact_size_and_hash_parity() {
        use std::collections::hash_map::DefaultHasher;

        for count in [0_usize, 1, 3, 4, 5, 8, 11] {
            let expected = (0..count).collect::<Vec<_>>();
            let chunked = ChunkedVec::<usize, 4>::from_vec(expected.clone());

            let mut iter = chunked.iter();
            let mut from_front = Vec::new();
            let mut from_back = Vec::new();
            let mut take_front = true;
            while iter.len() > 0 {
                let remaining = iter.len();
                assert_eq!(iter.size_hint(), (remaining, Some(remaining)));
                if take_front {
                    from_front.push(*iter.next().expect("front element"));
                } else {
                    from_back.push(*iter.next_back().expect("back element"));
                }
                take_front = !take_front;
            }
            assert_eq!(iter.next(), None);
            assert_eq!(iter.next_back(), None);
            from_back.reverse();
            from_front.extend(from_back);
            assert_eq!(from_front, expected);

            let slice_iter = ChunkedVecIter::from_slice(&expected);
            assert_eq!(slice_iter.len(), count);
            assert_eq!(slice_iter.copied().collect::<Vec<_>>(), expected);

            let mut vec_hasher = DefaultHasher::new();
            expected.hash(&mut vec_hasher);
            let mut chunked_hasher = DefaultHasher::new();
            chunked.hash(&mut chunked_hasher);
            assert_eq!(chunked_hasher.finish(), vec_hasher.finish());
        }
    }

    #[test]
    fn iter_from_matches_slice_suffix_across_chunk_boundaries() {
        for count in [0_usize, 1, 3, 4, 5, 8, 11] {
            let expected = (0..count).collect::<Vec<_>>();
            let chunked = ChunkedVec::<usize, 4>::from_vec(expected.clone());
            for start in 0..=count + 2 {
                let suffix = expected.get(start..).unwrap_or(&[]);
                let iter = chunked.iter_from(start);
                assert_eq!(iter.len(), suffix.len());
                assert_eq!(iter.clone().copied().collect::<Vec<_>>(), suffix);
                assert_eq!(
                    iter.rev().copied().collect::<Vec<_>>(),
                    suffix.iter().rev().copied().collect::<Vec<_>>()
                );
            }
        }
    }
}

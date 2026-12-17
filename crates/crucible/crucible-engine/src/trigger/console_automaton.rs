//! Streaming O(1)-per-byte KMP automaton for console substring matching.
//!
//! Avoids concatenating the entire console byte stream and rescanning from
//! offset zero on every incoming chunk. Each byte is visited once with state
//! bounded by the pattern length.

/// Streaming Knuth-Morris-Pratt byte automaton for exact substring matching.
///
/// Memory is O(`needle.len()`) regardless of how many console bytes are fed.
#[derive(Clone, Debug, PartialEq, Eq)]
pub struct ConsoleSubstringAutomaton {
    needle: Vec<u8>,
    failure: Vec<usize>,
    state: usize,
    matched: bool,
}

impl ConsoleSubstringAutomaton {
    /// Builds a streaming automaton for `needle`.
    ///
    /// An empty `needle` never matches, matching Crucible's console marker
    /// readiness semantics.
    #[must_use]
    pub fn new(needle: &[u8]) -> Self {
        let mut failure = vec![0usize; needle.len()];
        let mut prefix_len = 0usize;
        let mut index = 1usize;
        while index < needle.len() {
            while prefix_len > 0 && needle[index] != needle[prefix_len] {
                prefix_len = failure[prefix_len - 1];
            }
            if needle[index] == needle[prefix_len] {
                prefix_len += 1;
                failure[index] = prefix_len;
            }
            index += 1;
        }
        Self {
            needle: needle.to_vec(),
            failure,
            state: 0,
            matched: false,
        }
    }

    /// Feeds `chunk` through the automaton and reports whether the needle has
    /// matched at any point in the cumulative stream.
    pub fn feed(&mut self, chunk: &[u8]) -> bool {
        if self.matched {
            return true;
        }
        if self.feed_detect_new_match(chunk) {
            self.matched = true;
        }
        self.matched
    }

    /// Feeds `chunk` through the automaton and reports whether at least one
    /// match completed on a byte belonging to `chunk`.
    ///
    /// Unlike [`Self::feed`], this continues advancing the prefix state past
    /// earlier matches so callers evaluating matches that complete at a
    /// specific boundary (`event.at() == at`) detect matches ending in `chunk`
    /// even when the same substring also appeared earlier in the stream.
    pub fn feed_detect_new_match(&mut self, chunk: &[u8]) -> bool {
        self.feed_count_matches(chunk) > 0
    }

    /// Feeds `chunk` through the automaton and returns the exact number of
    /// matches whose final byte lies in `chunk` (saturating at `u32::MAX`).
    ///
    /// Preserves partial prefix state across chunk boundaries and continues
    /// scanning past each completed match via the KMP failure table.
    pub fn feed_count_matches(&mut self, chunk: &[u8]) -> u32 {
        if self.needle.is_empty() {
            return 0;
        }
        let mut matches = 0u32;
        for &byte in chunk {
            while self.state > 0 && self.needle[self.state] != byte {
                self.state = self.failure[self.state - 1];
            }
            if self.needle[self.state] == byte {
                self.state += 1;
                if self.state == self.needle.len() {
                    matches = matches.saturating_add(1);
                    self.matched = true;
                    self.state = self.failure[self.state - 1];
                }
            }
        }
        matches
    }

    /// Reports whether the needle has matched in any chunk fed so far.
    #[must_use]
    pub const fn matched(&self) -> bool {
        self.matched
    }
}

/// Reports whether a regex pattern is a non-empty plain literal byte string
/// containing no regex metacharacters.
#[must_use]
pub fn is_plain_literal_regex(pattern: &str) -> bool {
    !pattern.is_empty()
        && !pattern.bytes().any(|byte| {
            matches!(
                byte,
                b'\\'
                    | b'.'
                    | b'+'
                    | b'*'
                    | b'?'
                    | b'('
                    | b')'
                    | b'|'
                    | b'['
                    | b']'
                    | b'{'
                    | b'}'
                    | b'^'
                    | b'$'
            )
        })
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_across_split_chunks_and_overlapping_prefixes() {
        let mut automaton = ConsoleSubstringAutomaton::new(b"aaab");
        assert!(!automaton.feed(b"aa"));
        assert!(!automaton.feed(b"aa"));
        assert!(automaton.feed(b"ab"));
        assert!(automaton.matched());

        let mut split = ConsoleSubstringAutomaton::new(b"READY");
        assert!(!split.feed(b"booting R"));
        assert!(!split.feed(b"EA"));
        assert!(split.feed(b"DY now"));
    }

    #[test]
    fn feed_detect_new_match_matches_boundary_regex_semantics() {
        let mut automaton = ConsoleSubstringAutomaton::new(b"READY");
        // Earlier match completes before boundary; trailing partial "RE" stays in state.
        assert!(automaton.feed_detect_new_match(b"READY...RE"));
        // Boundary chunk does not complete a match -> false.
        assert!(!automaton.feed_detect_new_match(b"boot"));
        // Earlier prefix followed by completion at boundary -> true.
        let mut split = ConsoleSubstringAutomaton::new(b"READY");
        assert!(!split.feed_detect_new_match(b"prefix REA"));
        assert!(split.feed_detect_new_match(b"DY suffix"));
    }

    #[test]
    fn empty_needle_never_matches() {
        let mut automaton = ConsoleSubstringAutomaton::new(b"");
        assert!(!automaton.feed(b"anything"));
        assert!(!automaton.feed_detect_new_match(b"anything"));
        assert!(!automaton.matched());
    }

    #[test]
    fn plain_literal_detector_rejects_regex_metacharacters() {
        assert!(is_plain_literal_regex("READY_01: ok-now"));
        assert!(!is_plain_literal_regex(""));
        assert!(!is_plain_literal_regex("ready.*now"));
        assert!(!is_plain_literal_regex("^READY$"));
        assert!(!is_plain_literal_regex("a|b"));
    }
}

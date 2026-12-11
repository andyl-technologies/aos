//! Ref-name patterns (`Terrane.Authz.Pattern`).
//!
//! A [`Pattern`] is a sequence of leading [`Segment`]s (literal component names
//! or single-component wildcard `*`), optionally followed by a trailing `**`
//! flag ([`Pattern::rest`]) matching zero or more additional components.
//!
//! ```text
//! heads/main     -> segments: [Literal("heads"), Literal("main")], rest: false
//! heads/pr/*     -> segments: [Literal("heads"), Literal("pr"), Any], rest: false
//! heads/**       -> segments: [Literal("heads")], rest: true
//! **             -> segments: [], rest: true
//! ```
//!
//! There is no intra-component wildcard matching (`pr-*` is the literal
//! component `"pr-*"`), and `**` is valid only in the final position.

use terrane_core::base::{valid_name, valid_utf8_name};

/// One leading component of a ref-name [`Pattern`] (`Terrane.Authz.Segment`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub enum Segment {
    /// Matches exactly this component byte sequence.
    Literal(Vec<u8>),
    /// Matches any single component, written `*`.
    Any,
}

impl Segment {
    /// Returns whether this segment accepts `component` (`Terrane.Authz.Segment.admits`).
    #[must_use]
    pub fn admits(&self, component: &[u8]) -> bool {
        match self {
            Self::Literal(name) => name.as_slice() == component,
            Self::Any => true,
        }
    }

    /// Renders this segment to its text bytes (`*` for [`Self::Any`]).
    #[must_use]
    pub fn render(&self) -> Vec<u8> {
        match self {
            Self::Literal(name) => name.clone(),
            Self::Any => vec![b'*'],
        }
    }

    /// Returns whether text can express this segment (`Terrane.Authz.Segment.wellFormed`):
    /// `*`, or a literal satisfying [`valid_name`] that is neither `*` nor `**`.
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        match self {
            Self::Any => true,
            Self::Literal(name) => valid_name(name) && name != b"*" && name != b"**",
        }
    }

    /// Returns whether a literal segment satisfies [`valid_utf8_name`] and is
    /// neither `*` nor `**` (`Terrane.Format.Token.segmentValid`).
    #[must_use]
    pub fn is_utf8_valid(&self) -> bool {
        match self {
            Self::Any => true,
            Self::Literal(name) => valid_utf8_name(name) && name != b"*" && name != b"**",
        }
    }
}

/// A ref-name pattern (`Terrane.Authz.Pattern`).
#[derive(Debug, Clone, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct Pattern {
    /// Leading components matched one-for-one.
    pub segments: Vec<Segment>,
    /// Whether the pattern ends in `**` and therefore covers any suffix past `segments`.
    pub rest: bool,
}

impl Pattern {
    /// Constructs a pattern covering only the exact ref `name` (`Terrane.Authz.Pattern.exact`).
    #[must_use]
    pub fn exact(name: Vec<Vec<u8>>) -> Self {
        Self {
            segments: name.into_iter().map(Segment::Literal).collect(),
            rest: false,
        }
    }

    /// Constructs the universal pattern `**` covering every ref name
    /// (`Terrane.Authz.Pattern.everything`).
    #[must_use]
    pub const fn everything() -> Self {
        Self {
            segments: Vec::new(),
            rest: true,
        }
    }

    /// Returns whether this pattern covers `name` (`Terrane.Authz.Pattern.covers`).
    ///
    /// Runs in a single linear pass with no backtracking.
    #[must_use]
    pub fn covers<C: AsRef<[u8]>>(&self, name: &[C]) -> bool {
        if name.len() < self.segments.len() {
            return false;
        }
        if !self.rest && name.len() != self.segments.len() {
            return false;
        }
        self.segments
            .iter()
            .zip(name.iter())
            .all(|(segment, component)| segment.admits(component.as_ref()))
    }

    /// Parses a pattern from `/`-separated text (`Terrane.Authz.Pattern.parse`).
    ///
    /// Rejects empty components, invalid entry names, and `**` anywhere except
    /// the final component.
    #[must_use]
    pub fn parse(text: &[u8]) -> Option<Self> {
        let parts = split_components(text);
        parse_segments(&parts)
    }

    /// Parses a pattern from UTF-8 text and verifies that every literal segment
    /// satisfies [`valid_utf8_name`].
    #[must_use]
    pub fn parse_utf8(text: &str) -> Option<Self> {
        let pattern = Self::parse(text.as_bytes())?;
        if pattern.is_valid() {
            Some(pattern)
        } else {
            None
        }
    }

    /// Returns the component texts of this pattern (`Terrane.Authz.Pattern.texts`).
    #[must_use]
    pub fn texts(&self) -> Vec<Vec<u8>> {
        let mut out: Vec<Vec<u8>> = self.segments.iter().map(Segment::render).collect();
        if self.rest {
            out.push(b"**".to_vec());
        }
        out
    }

    /// Renders this pattern to its canonical `/`-separated bytes
    /// (`Terrane.Authz.Pattern.render`).
    #[must_use]
    pub fn render(&self) -> Vec<u8> {
        join_components(&self.texts())
    }

    /// Returns whether text can express this pattern (`Terrane.Authz.Pattern.wellFormed`).
    #[must_use]
    pub fn is_well_formed(&self) -> bool {
        self.segments.iter().all(Segment::is_well_formed)
            && (self.rest || !self.segments.is_empty())
    }

    /// Returns whether this pattern is text-well-formed and every literal
    /// segment satisfies [`valid_utf8_name`] and is neither `*` nor `**`.
    #[must_use]
    pub fn is_valid(&self) -> bool {
        self.is_well_formed() && self.segments.iter().all(Segment::is_utf8_valid)
    }

    /// Returns whether this pattern is scoped to the WAL writer namespace
    /// (`wal/...`) (`Terrane.Authz.Pattern.isWalScoped`).
    ///
    /// WAL-scoped grants and caveats authorize only WAL inbox operations
    /// (`ref = Some(["wal", writer_id])`) and never cover domain-wide
    /// main-store object operations (`ref = None`).
    #[must_use]
    pub fn is_wal_scoped(&self) -> bool {
        matches!(self.segments.first(), Some(Segment::Literal(s)) if s.as_slice() == b"wal")
    }
}

/// Splits `/`-separated bytes into components (`Terrane.Authz.components`).
///
/// Always returns at least one component; empty text yields `[[]]`.
#[must_use]
pub fn split_components(text: &[u8]) -> Vec<Vec<u8>> {
    text.split(|&byte| byte == b'/')
        .map(<[u8]>::to_vec)
        .collect()
}

/// Joins components with `/` (`Terrane.Authz.joinComponents`).
#[must_use]
pub fn join_components<C: AsRef<[u8]>>(parts: &[C]) -> Vec<u8> {
    if parts.is_empty() {
        return Vec::new();
    }
    let total = parts.iter().map(|p| p.as_ref().len()).sum::<usize>() + parts.len() - 1;
    let mut out = Vec::with_capacity(total);
    for (idx, part) in parts.iter().enumerate() {
        if idx > 0 {
            out.push(b'/');
        }
        out.extend_from_slice(part.as_ref());
    }
    out
}

fn parse_segment(component: &[u8]) -> Option<Segment> {
    if component == b"*" {
        Some(Segment::Any)
    } else if component == b"**" {
        None
    } else if valid_name(component) {
        Some(Segment::Literal(component.to_vec()))
    } else {
        None
    }
}

fn parse_segments(parts: &[Vec<u8>]) -> Option<Pattern> {
    let (last, init) = parts.split_last()?;

    let mut segments = Vec::with_capacity(parts.len());
    for component in init {
        segments.push(parse_segment(component)?);
    }

    if last == b"**" {
        Some(Pattern {
            segments,
            rest: true,
        })
    } else {
        segments.push(parse_segment(last)?);
        Some(Pattern {
            segments,
            rest: false,
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn pattern_parse_render_and_cover() {
        let Some(p) = Pattern::parse(b"heads/pr/*") else {
            panic!("parse heads/pr/*");
        };
        assert!(p.is_valid());
        assert_eq!(p.render(), b"heads/pr/*");
        assert!(p.covers(&[b"heads".as_slice(), b"pr", b"42"]));
        assert!(!p.covers(&[b"heads".as_slice(), b"pr"]));
        assert!(!p.covers(&[b"heads".as_slice(), b"pr", b"42", b"extra"]));

        let Some(sub) = Pattern::parse(b"heads/**") else {
            panic!("parse heads/**");
        };
        assert!(sub.covers(&[b"heads".as_slice()]));
        assert!(sub.covers(&[b"heads".as_slice(), b"main"]));
        assert!(sub.covers(&[b"heads".as_slice(), b"a", b"b"]));
        assert!(!sub.covers(&[b"tags".as_slice(), b"v1"]));

        assert_eq!(Pattern::parse(b"heads/**/main"), None);
        assert_eq!(Pattern::parse(b""), None);
        assert_eq!(Pattern::parse(b"heads//main"), None);
        assert_eq!(Pattern::parse(b"heads/.."), None);

        // Non-UTF-8 bytes fail `is_valid()` while `parse` follows `validName`.
        let Some(non_utf8) = Pattern::parse(&[b'a', b'/', 0xFF]) else {
            panic!("parse non-utf8");
        };
        assert!(non_utf8.is_well_formed());
        assert!(!non_utf8.is_valid());
        assert_eq!(
            Pattern::parse_utf8("heads/main").map(|x| x.render()),
            Some(b"heads/main".to_vec())
        );
    }
}

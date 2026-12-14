//! Zero-dependency linear-time matcher for the portable ASCII pattern subset.
//!
//! Portable patterns are printable ASCII, exclude engine-specific groups,
//! character-set operators, and anchors, and permit escapes only for literal
//! `.` and `\`. Compiling to a bounded Thompson NFA avoids pulling Unicode
//! regex tables into WebAssembly and server binaries while guaranteeing
//! worst-case `O(|states| * |input|)` evaluation with no backtracking.

const MAX_REPETITION: usize = 1024;
const MAX_NFA_STATES: usize = 4096;

#[derive(Debug, Clone)]
enum Expr {
    Empty,
    Dot,
    Byte(u8),
    Class {
        negated: bool,
        bytes: [bool; 128],
    },
    Seq(Vec<Expr>),
    Alt(Vec<Expr>),
    Repeat {
        inner: Box<Expr>,
        min: usize,
        max: Option<usize>,
    },
}

#[derive(Debug, Clone)]
enum State {
    Split(usize, usize),
    Jump(usize),
    Dot(usize),
    Byte(u8, usize),
    Class {
        negated: bool,
        bytes: [bool; 128],
        next: usize,
    },
    Match,
}

/// Compiled Thompson NFA for a single portable ASCII regular expression.
#[derive(Debug, Clone)]
pub(super) struct PortablePattern {
    states: Vec<State>,
    start: usize,
}

impl PortablePattern {
    /// Parses and compiles a portable ASCII pattern.
    ///
    /// Returns `None` if the pattern violates syntax rules or exceeds the
    /// bounded NFA state budget.
    pub(super) fn compile(pattern: &str) -> Option<Self> {
        let mut parser = Parser {
            bytes: pattern.as_bytes(),
            pos: 0,
        };
        let expr = parser.parse_alt()?;
        if parser.pos != parser.bytes.len() {
            return None;
        }
        let mut builder = NfaBuilder { states: Vec::new() };
        let end = builder.push(State::Match)?;
        let start = builder.emit(&expr, end)?;
        Some(Self {
            states: builder.states,
            start,
        })
    }

    /// Returns `true` when the entire `value` matches the compiled pattern.
    pub(super) fn is_full_match(&self, value: &str) -> bool {
        let n = self.states.len();
        let mut current = vec![false; n];
        let mut next = vec![false; n];
        let mut stack = Vec::new();
        self.add_closure(self.start, &mut current, &mut stack);

        for ch in value.chars() {
            next.fill(false);
            let mut any = false;
            for (idx, active) in current.iter().enumerate() {
                if !*active {
                    continue;
                }
                match &self.states[idx] {
                    State::Dot(target) if ch != '\n' => {
                        self.add_closure(*target, &mut next, &mut stack);
                        any = true;
                    }
                    State::Byte(expected, target) if ch.is_ascii() && (ch as u8) == *expected => {
                        self.add_closure(*target, &mut next, &mut stack);
                        any = true;
                    }
                    State::Class {
                        negated,
                        bytes,
                        next: target,
                    } => {
                        let in_set = ch.is_ascii() && bytes[ch as usize];
                        if in_set != *negated {
                            self.add_closure(*target, &mut next, &mut stack);
                            any = true;
                        }
                    }
                    _ => {}
                }
            }
            if !any {
                return false;
            }
            std::mem::swap(&mut current, &mut next);
        }

        current
            .iter()
            .enumerate()
            .any(|(idx, active)| *active && matches!(self.states[idx], State::Match))
    }

    fn add_closure(&self, start: usize, active: &mut [bool], stack: &mut Vec<usize>) {
        stack.clear();
        stack.push(start);
        while let Some(idx) = stack.pop() {
            if active[idx] {
                continue;
            }
            active[idx] = true;
            match self.states[idx] {
                State::Split(left, right) => {
                    stack.push(left);
                    stack.push(right);
                }
                State::Jump(target) => stack.push(target),
                _ => {}
            }
        }
    }
}

struct Parser<'a> {
    bytes: &'a [u8],
    pos: usize,
}

impl Parser<'_> {
    fn peek(&self) -> Option<u8> {
        self.bytes.get(self.pos).copied()
    }

    fn bump(&mut self) -> Option<u8> {
        let b = self.peek()?;
        self.pos += 1;
        Some(b)
    }

    fn parse_alt(&mut self) -> Option<Expr> {
        let mut branches = vec![self.parse_seq()?];
        while self.peek() == Some(b'|') {
            self.pos += 1;
            branches.push(self.parse_seq()?);
        }
        if branches.len() == 1 {
            branches.pop()
        } else {
            Some(Expr::Alt(branches))
        }
    }

    fn parse_seq(&mut self) -> Option<Expr> {
        let mut items = Vec::new();
        while let Some(b) = self.peek() {
            if matches!(b, b'|' | b')') {
                break;
            }
            let atom = self.parse_atom()?;
            let quantified = self.parse_quantifier(atom)?;
            items.push(quantified);
        }
        match items.len() {
            0 => Some(Expr::Empty),
            1 => items.pop(),
            _ => Some(Expr::Seq(items)),
        }
    }

    fn parse_atom(&mut self) -> Option<Expr> {
        match self.bump()? {
            b'(' => {
                let inner = self.parse_alt()?;
                if self.bump() != Some(b')') {
                    return None;
                }
                Some(inner)
            }
            b'[' => self.parse_class(),
            b'.' => Some(Expr::Dot),
            b'\\' => match self.bump()? {
                b'.' => Some(Expr::Byte(b'.')),
                b'\\' => Some(Expr::Byte(b'\\')),
                _ => None,
            },
            b'*' | b'+' | b'?' | b'{' | b')' => None,
            b => Some(Expr::Byte(b)),
        }
    }

    fn parse_class(&mut self) -> Option<Expr> {
        let mut bytes = [false; 128];
        let negated = if self.peek() == Some(b'^') {
            self.pos += 1;
            true
        } else {
            false
        };

        let mut count = 0usize;
        while let Some(b) = self.peek() {
            if b == b']' && count > 0 {
                self.pos += 1;
                return Some(Expr::Class { negated, bytes });
            }
            let start = self.parse_class_byte()?;
            if self.peek() == Some(b'-') && self.bytes.get(self.pos + 1).copied() != Some(b']') {
                self.pos += 1;
                let end = self.parse_class_byte()?;
                if start > end {
                    return None;
                }
                for ch in start..=end {
                    bytes[usize::from(ch)] = true;
                }
            } else {
                bytes[usize::from(start)] = true;
            }
            count += 1;
        }
        None
    }

    fn parse_class_byte(&mut self) -> Option<u8> {
        match self.bump()? {
            b'\\' => match self.bump()? {
                b'.' => Some(b'.'),
                b'\\' => Some(b'\\'),
                _ => None,
            },
            b if b < 128 => Some(b),
            _ => None,
        }
    }

    fn parse_quantifier(&mut self, inner: Expr) -> Option<Expr> {
        let (min, max) = match self.peek() {
            Some(b'*') => {
                self.pos += 1;
                (0, None)
            }
            Some(b'+') => {
                self.pos += 1;
                (1, None)
            }
            Some(b'?') => {
                self.pos += 1;
                (0, Some(1))
            }
            Some(b'{') => self.parse_braced_quantifier()?,
            _ => return Some(inner),
        };
        // Non-greedy suffix `?` is equivalent for full-string matching, reject
        // stacked quantifiers like `a**` or `a++`.
        if self.peek() == Some(b'?') {
            self.pos += 1;
        }
        if matches!(self.peek(), Some(b'*' | b'+' | b'?' | b'{')) {
            return None;
        }
        Some(Expr::Repeat {
            inner: Box::new(inner),
            min,
            max,
        })
    }

    fn parse_braced_quantifier(&mut self) -> Option<(usize, Option<usize>)> {
        self.pos += 1; // consume '{'
        let min = self.parse_number()?;
        if min > MAX_REPETITION {
            return None;
        }
        match self.bump()? {
            b'}' => Some((min, Some(min))),
            b',' => {
                if self.peek() == Some(b'}') {
                    self.pos += 1;
                    Some((min, None))
                } else {
                    let max = self.parse_number()?;
                    if max < min || max > MAX_REPETITION || self.bump() != Some(b'}') {
                        return None;
                    }
                    Some((min, Some(max)))
                }
            }
            _ => None,
        }
    }

    fn parse_number(&mut self) -> Option<usize> {
        let start = self.pos;
        while self.peek().is_some_and(|b| b.is_ascii_digit()) {
            self.pos += 1;
        }
        if self.pos == start {
            return None;
        }
        std::str::from_utf8(&self.bytes[start..self.pos])
            .ok()?
            .parse::<usize>()
            .ok()
    }
}

struct NfaBuilder {
    states: Vec<State>,
}

impl NfaBuilder {
    fn push(&mut self, state: State) -> Option<usize> {
        if self.states.len() >= MAX_NFA_STATES {
            return None;
        }
        let idx = self.states.len();
        self.states.push(state);
        Some(idx)
    }

    fn emit(&mut self, expr: &Expr, next: usize) -> Option<usize> {
        match expr {
            Expr::Empty => Some(next),
            Expr::Dot => self.push(State::Dot(next)),
            Expr::Byte(b) => self.push(State::Byte(*b, next)),
            Expr::Class { negated, bytes } => self.push(State::Class {
                negated: *negated,
                bytes: *bytes,
                next,
            }),
            Expr::Seq(items) => {
                let mut target = next;
                for item in items.iter().rev() {
                    target = self.emit(item, target)?;
                }
                Some(target)
            }
            Expr::Alt(branches) => {
                let mut iter = branches.iter().rev();
                let last = iter.next()?;
                let mut acc = self.emit(last, next)?;
                for branch in iter {
                    let left = self.emit(branch, next)?;
                    acc = self.push(State::Split(left, acc))?;
                }
                Some(acc)
            }
            Expr::Repeat { inner, min, max } => {
                let mut tail = match max {
                    None => {
                        // Zero or more repetitions of `inner`, then `next`.
                        let split = self.push(State::Jump(next))?;
                        let body = self.emit(inner, split)?;
                        self.states[split] = State::Split(body, next);
                        split
                    }
                    Some(limit) => {
                        let mut target = next;
                        for _ in *min..*limit {
                            let body = self.emit(inner, target)?;
                            target = self.push(State::Split(body, next))?;
                        }
                        target
                    }
                };
                for _ in 0..*min {
                    tail = self.emit(inner, tail)?;
                }
                Some(tail)
            }
        }
    }
}

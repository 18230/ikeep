//! Bounded Thompson NFA regular expression matcher for DOMAIN-REGEX rules (ReDoS-free).
use std::io;

#[derive(Clone, Debug)]
enum Instr {
    Literal(u8),
    Any,
    Class {
        ranges: Vec<(u8, u8)>,
        negated: bool,
    },
    AnchorStart,
    AnchorEnd,
    Split(usize, usize),
    Jump(usize),
    Match,
}

#[derive(Clone, Debug)]
pub struct Regex {
    pattern: String,
    code: Vec<Instr>,
}

impl PartialEq for Regex {
    fn eq(&self, other: &Self) -> bool {
        self.pattern == other.pattern
    }
}
impl Eq for Regex {}

fn err(msg: &str) -> io::Error {
    io::Error::new(io::ErrorKind::InvalidData, msg)
}

#[derive(Clone)]
struct Frag {
    start: usize,
    outs: Vec<(usize, bool)>, // (instr_idx, is_second_branch)
}

struct Compiler<'a> {
    bytes: &'a [u8],
    pos: usize,
    code: Vec<Instr>,
}

impl<'a> Compiler<'a> {
    fn new(pattern: &'a str) -> Self {
        Self {
            bytes: pattern.as_bytes(),
            pos: 0,
            code: Vec::new(),
        }
    }

    fn emit(&mut self, instr: Instr) -> usize {
        let idx = self.code.len();
        self.code.push(instr);
        idx
    }

    fn patch(&mut self, outs: &[(usize, bool)], target: usize) {
        for &(idx, second) in outs {
            match &mut self.code[idx] {
                Instr::Jump(t) => *t = target,
                Instr::Split(a, b) => {
                    if second {
                        *b = target;
                    } else {
                        *a = target;
                    }
                }
                _ => {}
            }
        }
    }

    fn compile(mut self, raw: &str) -> io::Result<Regex> {
        if raw.len() > 256 {
            return Err(err("DOMAIN-REGEX pattern too long"));
        }
        let frag = self.parse_alt()?;
        if self.pos != self.bytes.len() {
            return Err(err("unexpected character in DOMAIN-REGEX"));
        }
        let m = self.emit(Instr::Match);
        self.patch(&frag.outs, m);
        Ok(Regex {
            pattern: raw.to_owned(),
            code: self.code,
        })
    }

    fn parse_alt(&mut self) -> io::Result<Frag> {
        let mut left = self.parse_concat()?;
        while self.pos < self.bytes.len() && self.bytes[self.pos] == b'|' {
            self.pos += 1;
            let right = self.parse_concat()?;
            let split = self.emit(Instr::Split(left.start, right.start));
            let mut outs = left.outs;
            outs.extend(right.outs);
            left = Frag { start: split, outs };
            let _ = split;
        }
        Ok(left)
    }

    fn parse_concat(&mut self) -> io::Result<Frag> {
        let mut head: Option<Frag> = None;
        while self.pos < self.bytes.len() {
            let b = self.bytes[self.pos];
            if b == b'|' || b == b')' {
                break;
            }
            let atom = self.parse_quantified()?;
            head = Some(match head {
                None => atom,
                Some(prev) => {
                    self.patch(&prev.outs, atom.start);
                    Frag {
                        start: prev.start,
                        outs: atom.outs,
                    }
                }
            });
        }
        Ok(match head {
            Some(f) => f,
            None => {
                let j = self.emit(Instr::Jump(0));
                Frag {
                    start: j,
                    outs: vec![(j, false)],
                }
            }
        })
    }

    fn parse_quantified(&mut self) -> io::Result<Frag> {
        let mut frag = self.parse_atom()?;
        while self.pos < self.bytes.len() {
            match self.bytes[self.pos] {
                b'*' => {
                    self.pos += 1;
                    let s = self.emit(Instr::Split(frag.start, 0));
                    self.patch(&frag.outs, s);
                    frag = Frag {
                        start: s,
                        outs: vec![(s, true)],
                    };
                }
                b'+' => {
                    self.pos += 1;
                    let s = self.emit(Instr::Split(frag.start, 0));
                    self.patch(&frag.outs, s);
                    frag = Frag {
                        start: frag.start,
                        outs: vec![(s, true)],
                    };
                }
                b'?' => {
                    self.pos += 1;
                    let s = self.emit(Instr::Split(frag.start, 0));
                    let mut outs = frag.outs;
                    outs.push((s, true));
                    frag = Frag { start: s, outs };
                }
                _ => break,
            }
        }
        Ok(frag)
    }

    fn parse_atom(&mut self) -> io::Result<Frag> {
        let b = self.bytes[self.pos];
        match b {
            b'^' => {
                self.pos += 1;
                let i = self.emit(Instr::AnchorStart);
                let j = self.emit(Instr::Jump(0));
                Ok(Frag {
                    start: i,
                    outs: vec![(j, false)],
                })
            }
            b'$' => {
                self.pos += 1;
                let i = self.emit(Instr::AnchorEnd);
                let j = self.emit(Instr::Jump(0));
                Ok(Frag {
                    start: i,
                    outs: vec![(j, false)],
                })
            }
            b'.' => {
                self.pos += 1;
                let i = self.emit(Instr::Any);
                let j = self.emit(Instr::Jump(0));
                Ok(Frag {
                    start: i,
                    outs: vec![(j, false)],
                })
            }
            b'(' => {
                self.pos += 1;
                if self.bytes[self.pos..].starts_with(b"?:") {
                    self.pos += 2;
                }
                let inner = self.parse_alt()?;
                if self.pos >= self.bytes.len() || self.bytes[self.pos] != b')' {
                    return Err(err("unclosed '(' in DOMAIN-REGEX"));
                }
                self.pos += 1;
                Ok(inner)
            }
            b'[' => self.parse_class(),
            b'\\' => self.parse_escape(),
            b'*' | b'+' | b'?' => Err(err("dangling quantifier in DOMAIN-REGEX")),
            _ => {
                self.pos += 1;
                let i = self.emit(Instr::Literal(b.to_ascii_lowercase()));
                let j = self.emit(Instr::Jump(0));
                Ok(Frag {
                    start: i,
                    outs: vec![(j, false)],
                })
            }
        }
    }

    fn parse_escape(&mut self) -> io::Result<Frag> {
        self.pos += 1;
        if self.pos >= self.bytes.len() {
            return Err(err("trailing backslash in DOMAIN-REGEX"));
        }
        let c = self.bytes[self.pos];
        self.pos += 1;
        let instr = match c {
            b'd' => Instr::Class {
                ranges: vec![(b'0', b'9')],
                negated: false,
            },
            b'D' => Instr::Class {
                ranges: vec![(b'0', b'9')],
                negated: true,
            },
            b'w' => Instr::Class {
                ranges: vec![(b'a', b'z'), (b'0', b'9'), (b'_', b'_')],
                negated: false,
            },
            b's' => Instr::Class {
                ranges: vec![(b' ', b' '), (b'\t', b'\t')],
                negated: false,
            },
            other => Instr::Literal(other.to_ascii_lowercase()),
        };
        let i = self.emit(instr);
        let j = self.emit(Instr::Jump(0));
        Ok(Frag {
            start: i,
            outs: vec![(j, false)],
        })
    }

    fn parse_class(&mut self) -> io::Result<Frag> {
        self.pos += 1;
        let negated = if self.pos < self.bytes.len() && self.bytes[self.pos] == b'^' {
            self.pos += 1;
            true
        } else {
            false
        };
        let mut ranges = Vec::new();
        let mut first = true;
        while self.pos < self.bytes.len() {
            if !first && self.bytes[self.pos] == b']' {
                self.pos += 1;
                let i = self.emit(Instr::Class { ranges, negated });
                let j = self.emit(Instr::Jump(0));
                return Ok(Frag {
                    start: i,
                    outs: vec![(j, false)],
                });
            }
            first = false;
            let lo = self.read_class_byte()?;
            if self.pos + 1 < self.bytes.len()
                && self.bytes[self.pos] == b'-'
                && self.bytes[self.pos + 1] != b']'
            {
                self.pos += 1;
                let hi = self.read_class_byte()?;
                if lo > hi {
                    return Err(err("invalid range in DOMAIN-REGEX character class"));
                }
                ranges.push((lo, hi));
            } else {
                ranges.push((lo, lo));
            }
        }
        Err(err("unclosed '[' in DOMAIN-REGEX"))
    }

    fn read_class_byte(&mut self) -> io::Result<u8> {
        if self.pos >= self.bytes.len() {
            return Err(err("unterminated character class in DOMAIN-REGEX"));
        }
        if self.bytes[self.pos] == b'\\' {
            self.pos += 1;
            if self.pos >= self.bytes.len() {
                return Err(err("trailing backslash in DOMAIN-REGEX"));
            }
        }
        let b = self.bytes[self.pos].to_ascii_lowercase();
        self.pos += 1;
        Ok(b)
    }
}

impl Regex {
    pub fn parse(pattern: &str) -> io::Result<Self> {
        Compiler::new(pattern).compile(pattern)
    }

    pub fn is_match(&self, input: &str) -> bool {
        let bytes = input.as_bytes();
        // Search anywhere unless anchored with ^ (standard regex semantics).
        for start_pos in 0..=bytes.len() {
            if self.matches_at(bytes, start_pos) {
                return true;
            }
        }
        false
    }

    fn matches_at(&self, bytes: &[u8], start_pos: usize) -> bool {
        let mut states = Vec::new();
        let mut visited = vec![0usize; self.code.len()];
        let mut step_id = 1usize;
        self.add_state(
            &mut states,
            &mut visited,
            step_id,
            0,
            start_pos,
            bytes.len(),
        );
        let mut next = Vec::new();
        for &ch in &bytes[start_pos..] {
            if states.is_empty() {
                return false;
            }
            for &pc in &states {
                if matches!(self.code[pc], Instr::Match) {
                    return true;
                }
            }
            step_id += 1;
            next.clear();
            let c = ch.to_ascii_lowercase();
            let next_pos = start_pos + (step_id - 1);
            for &pc in &states {
                let matched = match &self.code[pc] {
                    Instr::Literal(x) => *x == c,
                    Instr::Any => true,
                    Instr::Class { ranges, negated } => {
                        let hit = ranges.iter().any(|&(lo, hi)| (lo..=hi).contains(&c));
                        hit ^ *negated
                    }
                    _ => false,
                };
                if matched {
                    self.add_state(
                        &mut next,
                        &mut visited,
                        step_id,
                        pc + 1,
                        next_pos,
                        bytes.len(),
                    );
                }
            }
            std::mem::swap(&mut states, &mut next);
        }
        states
            .iter()
            .any(|&pc| matches!(self.code[pc], Instr::Match))
    }

    fn add_state(
        &self,
        list: &mut Vec<usize>,
        visited: &mut [usize],
        step_id: usize,
        pc: usize,
        pos: usize,
        len: usize,
    ) {
        if pc >= self.code.len() || visited[pc] == step_id {
            return;
        }
        visited[pc] = step_id;
        match self.code[pc] {
            Instr::Jump(t) => self.add_state(list, visited, step_id, t, pos, len),
            Instr::Split(a, b) => {
                self.add_state(list, visited, step_id, a, pos, len);
                self.add_state(list, visited, step_id, b, pos, len);
            }
            Instr::AnchorStart => {
                if pos == 0 {
                    self.add_state(list, visited, step_id, pc + 1, pos, len);
                }
            }
            Instr::AnchorEnd => {
                if pos == len {
                    self.add_state(list, visited, step_id, pc + 1, pos, len);
                }
            }
            _ => list.push(pc),
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn matches_anchored_and_grouped_domain_patterns() {
        let re = Regex::parse(r"^(ad|track)[0-9]+\.example\.(com|net)$").unwrap();
        assert!(re.is_match("ad12.example.com"));
        assert!(re.is_match("TRACK0.example.net"));
        assert!(!re.is_match("sub.ad12.example.com"));
        assert!(!re.is_match("ad12.example.org"));

        let unanchored = Regex::parse(r"video-[a-z]+\d+").unwrap();
        assert!(unanchored.is_match("cdn.video-edge42.internal"));
        assert!(!unanchored.is_match("cdn.video-42.internal"));
    }
}

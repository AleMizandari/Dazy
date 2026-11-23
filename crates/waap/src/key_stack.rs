//! The name of the value that is being looked at: subkeys joined with dots,
//! pushed and popped as the deep parser descends. Port of KeyStack.cc.
//!
//! The first subkey says where in the request the value is (`url_param`,
//! `header`, `cookie`, `body`, ...). It is reported by `first()` and is not part
//! of `str()`.
//!
//! The original keeps keys of up to 1023 bytes in a fixed buffer and longer ones
//! in a string. That is more than an optimisation: the two disagree in corner
//! cases (empty subkeys, subkeys that contain a dot, what is left after a long
//! key is popped back), and what is reported depends on which one was in use.
//! Both are kept here, with the same switch-over point, so that the results are
//! the same for every sequence of pushes and pops.

/// Keys shorter than this, counting one byte for a terminator, are kept as
/// separate subkeys.
const MAX_KEY_SIZE: usize = 1024;

/// A dot-joined key that subkeys are pushed on and popped off.
#[derive(Debug, Clone)]
pub struct KeyStack {
    /// Counted separately from the subkeys: some pushes do not count.
    name_depth: isize,
    /// Always `MAX_KEY_SIZE` long; the key is the first `total` bytes. What is
    /// behind them is left over from earlier keys and can show up again, as in
    /// the original, after a long key was cleared.
    buffer: Vec<u8>,
    total: usize,
    /// Where each subkey starts in `buffer`, and how long it is.
    positions: Vec<usize>,
    lengths: Vec<usize>,
    using_buffer: bool,
    fallback_key: Vec<u8>,
    /// Length of `fallback_key` before each subkey was added.
    fallback_stack: Vec<usize>,
}

impl Default for KeyStack {
    fn default() -> Self {
        Self::new()
    }
}

impl KeyStack {
    pub fn new() -> Self {
        Self {
            name_depth: 0,
            buffer: vec![0; MAX_KEY_SIZE],
            total: 0,
            positions: Vec::new(),
            lengths: Vec::new(),
            using_buffer: true,
            fallback_key: Vec::new(),
            fallback_stack: Vec::new(),
        }
    }

    /// Adds a subkey. A subkey that is not empty and not the first is joined
    /// with a dot. `count_depth` says whether `depth()` grows.
    pub fn push(&mut self, subkey: &[u8], count_depth: bool) {
        // looks at the short form even when the long one is in use, as the original does
        let dot_needed = !self.positions.is_empty() && !subkey.is_empty();
        if self.using_buffer {
            let needed = subkey.len() + usize::from(dot_needed) + 1;
            if self.total + needed < MAX_KEY_SIZE {
                if dot_needed {
                    self.buffer[self.total] = b'.';
                    self.total += 1;
                }
                self.positions.push(self.total);
                self.lengths.push(subkey.len());
                self.buffer[self.total..self.total + subkey.len()].copy_from_slice(subkey);
                self.total += subkey.len();
                self.buffer[self.total] = 0;
            } else {
                self.switch_to_fallback();
            }
        }
        if !self.using_buffer {
            self.fallback_stack.push(self.fallback_key.len());
            if dot_needed {
                self.fallback_key.push(b'.');
            }
            self.fallback_key.extend_from_slice(subkey);
        }
        if count_depth {
            self.name_depth += 1;
        }
    }

    /// Removes the last subkey. Popping an empty stack changes nothing, not
    /// even the depth.
    pub fn pop(&mut self, count_depth: bool) {
        if self.using_buffer {
            let Some(&start) = self.positions.last() else { return };
            let mut end = start;
            if self.positions.len() > 1 && self.lengths.last().is_some_and(|&len| len > 0) {
                if end > 0 && self.buffer[end - 1] == b'.' {
                    end -= 1;
                }
            } else if self.positions.len() == 1 {
                end = 0;
            }
            self.positions.pop();
            self.lengths.pop();
            self.total = end;
            self.buffer[end] = 0;
        } else {
            let Some(&start) = self.fallback_stack.last() else { return };
            if self.fallback_key.is_empty() {
                return;
            }
            self.fallback_key.truncate(start);
            self.fallback_stack.pop();
            if self.fallback_key.len() + 1 < MAX_KEY_SIZE {
                self.rebuild_buffer_from_fallback();
            }
        }
        if count_depth {
            self.name_depth -= 1;
        }
    }

    pub fn empty(&self) -> bool {
        if self.using_buffer {
            self.positions.is_empty()
        } else {
            self.fallback_key.is_empty()
        }
    }

    pub fn clear(&mut self) {
        if self.using_buffer {
            self.positions.clear();
            self.lengths.clear();
        } else {
            // the subkey positions of the long key are left behind, as in the original
            self.fallback_key.clear();
            self.fallback_stack.clear();
            self.using_buffer = true;
        }
        self.total = 0;
        self.buffer[0] = 0;
        self.name_depth = 0;
    }

    /// How many counted subkeys there are, the first one included. Wraps around
    /// like the original's when more were popped than pushed.
    pub fn depth(&self) -> usize {
        self.name_depth as usize
    }

    /// Length of `str()`.
    pub fn size(&self) -> usize {
        self.str().len()
    }

    /// The key without its first subkey.
    pub fn str(&self) -> &[u8] {
        if self.using_buffer {
            match self.positions.get(1) {
                Some(&second) if second < self.total => &self.buffer[second..self.total],
                _ => b"",
            }
        } else {
            match self.fallback_stack.get(1) {
                // the entry points at the dot before the second subkey
                Some(&dot) if dot + 1 < self.fallback_key.len() => &self.fallback_key[dot + 1..],
                _ => b"",
            }
        }
    }

    /// `str()` as C code reading a C string sees it: cut at the first NUL byte.
    pub fn c_str(&self) -> &[u8] {
        let key = self.str();
        let end = key.iter().position(|&c| c == 0).unwrap_or(key.len());
        &key[..end]
    }

    /// The first subkey: the part of the request the value is in.
    pub fn first(&self) -> &[u8] {
        if self.using_buffer {
            match (self.positions.first(), self.lengths.first()) {
                (Some(&start), Some(&len)) => &self.buffer[start..start + len],
                _ => b"",
            }
        } else {
            match self.fallback_stack.len() {
                0 => b"",
                1 => &self.fallback_key,
                _ => {
                    let dot = self.fallback_stack[1];
                    if dot == 0 || dot > self.fallback_key.len() {
                        b""
                    } else {
                        &self.fallback_key[..dot]
                    }
                }
            }
        }
    }

    fn switch_to_fallback(&mut self) {
        self.fallback_key = self.buffer[..self.total].to_vec();
        self.fallback_stack.clear();
        for (i, &position) in self.positions.iter().enumerate() {
            // one before the subkey: the dot, when there is one
            self.fallback_stack.push(if i == 0 { 0 } else { position.wrapping_sub(1) });
        }
        self.using_buffer = false;
    }

    /// Back to the short form. The subkeys are found again by splitting at the
    /// dots, so a subkey that contains a dot comes back as two.
    fn rebuild_buffer_from_fallback(&mut self) {
        if self.fallback_key.len() + 1 >= MAX_KEY_SIZE {
            return;
        }
        let total = self.fallback_key.len();
        self.buffer[..total].copy_from_slice(&self.fallback_key);
        self.buffer[total] = 0;
        self.total = total;
        self.fallback_key.clear();
        self.positions.clear();
        self.lengths.clear();
        let mut pos = 0;
        while pos < total {
            self.positions.push(pos);
            let start = pos;
            while pos < total && self.buffer[pos] != b'.' {
                pos += 1;
            }
            self.lengths.push(pos - start);
            if pos < total {
                pos += 1;
            }
        }
        self.fallback_stack.clear();
        self.using_buffer = true;
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn state(key: &KeyStack) -> (String, String, usize, usize, bool) {
        (
            String::from_utf8_lossy(key.first()).into_owned(),
            String::from_utf8_lossy(key.str()).into_owned(),
            key.depth(),
            key.size(),
            key.empty(),
        )
    }

    #[test]
    fn first_subkey_is_not_part_of_the_key() {
        let mut key = KeyStack::new();
        assert_eq!(state(&key), ("".into(), "".into(), 0, 0, true));
        key.push(b"body", true);
        assert_eq!(state(&key), ("body".into(), "".into(), 1, 0, false));
        key.push(b"a", true);
        key.push(b"b", true);
        assert_eq!(state(&key), ("body".into(), "a.b".into(), 3, 3, false));
        key.pop(true);
        assert_eq!(state(&key), ("body".into(), "a".into(), 2, 1, false));
        key.pop(true);
        key.pop(true);
        assert_eq!(state(&key), ("".into(), "".into(), 0, 0, true));
        // nothing to pop: the depth stays
        key.pop(true);
        assert_eq!(key.depth(), 0);
    }

    #[test]
    fn uncounted_subkeys() {
        let mut key = KeyStack::new();
        key.push(b"url_param", true);
        key.push(b"q", true);
        key.push(b"#base64", false);
        assert_eq!(state(&key), ("url_param".into(), "q.#base64".into(), 2, 9, false));
        key.pop(false);
        assert_eq!(state(&key), ("url_param".into(), "q".into(), 2, 1, false));
    }

    #[test]
    fn empty_subkeys_get_no_dot() {
        let mut key = KeyStack::new();
        key.push(b"body", true);
        key.push(b"", true);
        assert_eq!(state(&key), ("body".into(), "".into(), 2, 0, false));
        // the key now starts at the dot that joins the third subkey
        key.push(b"x", true);
        assert_eq!(state(&key), ("body".into(), ".x".into(), 3, 2, false));
        key.pop(true);
        key.pop(true);
        assert_eq!(state(&key), ("body".into(), "".into(), 1, 0, false));

        let mut key = KeyStack::new();
        key.push(b"", true);
        key.push(b"a", true);
        assert_eq!(state(&key), ("".into(), "a".into(), 2, 1, false));
    }

    #[test]
    fn c_str_stops_at_nul() {
        let mut key = KeyStack::new();
        key.push(b"body", true);
        key.push(b"a\0b", true);
        assert_eq!(key.str(), b"a\0b");
        assert_eq!(key.c_str(), b"a");
    }

    #[test]
    fn long_keys() {
        let mut key = KeyStack::new();
        key.push(b"body", true);
        key.push(b"a.b", true);
        let long = vec![b'x'; 1100];
        key.push(&long, true);
        assert_eq!(key.first(), b"body");
        assert_eq!(key.str().len(), 3 + 1 + 1100);
        assert_eq!(key.depth(), 3);
        key.pop(true);
        // back in the short form, where "a.b" has become two subkeys
        assert_eq!(state(&key), ("body".into(), "a.b".into(), 2, 3, false));
        key.pop(true);
        assert_eq!(state(&key), ("body".into(), "a".into(), 1, 1, false));
        key.clear();
        assert_eq!(state(&key), ("".into(), "".into(), 0, 0, true));
    }
}

//! A small Aho-Corasick automaton over bytes. One pass over the text finds every pattern.
//!
//! Edges are sparse and sorted, so memory follows the pattern bytes and not 256 times the node
//! count. The root has a dense table. Failure links are followed while scanning, which is linear
//! in the text in total. Hits of patterns that end at the same byte come out through the chain
//! of dictionary links, so the work per byte is the number of hits and nothing more.

const NONE: u32 = 0;

struct Node {
    edge_start: u32,
    edge_len: u16,
    fail: u32,
    out_start: u32,
    out_len: u32,
    /// Nearest proper suffix node that has output, or `NONE`.
    dict: u32,
}

pub(super) struct Automaton {
    nodes: Vec<Node>,
    edges: Vec<(u8, u32)>,
    root: [u32; 256],
    outs: Vec<u32>,
}

impl Automaton {
    /// Builds the automaton. Pattern ids are the positions in `patterns`. Empty patterns are
    /// ignored (the caller refuses them earlier).
    pub(super) fn new<'a>(patterns: impl IntoIterator<Item = &'a [u8]>) -> Automaton {
        let mut kids: Vec<Vec<(u8, u32)>> = vec![Vec::new()];
        let mut outs: Vec<Vec<u32>> = vec![Vec::new()];
        for (id, p) in patterns.into_iter().enumerate() {
            if p.is_empty() {
                continue;
            }
            let mut at = 0usize;
            for &b in p {
                let next = match kids[at].binary_search_by_key(&b, |e| e.0) {
                    Ok(i) => kids[at][i].1 as usize,
                    Err(i) => {
                        let n = kids.len();
                        kids.push(Vec::new());
                        outs.push(Vec::new());
                        kids[at].insert(i, (b, n as u32));
                        n
                    }
                };
                at = next;
            }
            outs[at].push(id as u32);
        }
        let n = kids.len();
        let mut fail = vec![0u32; n];
        let mut dict = vec![NONE; n];
        let go = |kids: &Vec<Vec<(u8, u32)>>, s: usize, b: u8| -> Option<u32> {
            kids[s]
                .binary_search_by_key(&b, |e| e.0)
                .ok()
                .map(|i| kids[s][i].1)
        };
        let mut queue: std::collections::VecDeque<usize> = std::collections::VecDeque::new();
        for &(_, v) in &kids[0] {
            queue.push_back(v as usize);
        }
        while let Some(u) = queue.pop_front() {
            let children = kids[u].clone();
            for (b, v) in children {
                let mut f = fail[u] as usize;
                let target = loop {
                    if let Some(t) = go(&kids, f, b) {
                        break t;
                    }
                    if f == 0 {
                        break 0;
                    }
                    f = fail[f] as usize;
                };
                fail[v as usize] = target;
                let t = target as usize;
                dict[v as usize] = if !outs[t].is_empty() { target } else { dict[t] };
                queue.push_back(v as usize);
            }
        }
        let mut nodes = Vec::with_capacity(n);
        let mut edges = Vec::new();
        let mut flat = Vec::new();
        for i in 0..n {
            nodes.push(Node {
                edge_start: edges.len() as u32,
                edge_len: kids[i].len() as u16,
                fail: fail[i],
                out_start: flat.len() as u32,
                out_len: outs[i].len() as u32,
                dict: dict[i],
            });
            edges.extend_from_slice(&kids[i]);
            flat.extend_from_slice(&outs[i]);
        }
        let mut root = [NONE; 256];
        for &(b, v) in &kids[0] {
            root[b as usize] = v;
        }
        Automaton {
            nodes,
            edges,
            root,
            outs: flat,
        }
    }

    fn go(&self, state: u32, b: u8) -> Option<u32> {
        if state == 0 {
            let t = self.root[b as usize];
            return (t != NONE).then_some(t);
        }
        let n = &self.nodes[state as usize];
        let e = &self.edges[n.edge_start as usize..n.edge_start as usize + n.edge_len as usize];
        e.binary_search_by_key(&b, |x| x.0).ok().map(|i| e[i].1)
    }

    /// Scans `text` once. `hit(end, pattern)` gets the exclusive end offset and the pattern id.
    /// Return `false` from it to stop.
    pub(super) fn scan(&self, text: &[u8], mut hit: impl FnMut(usize, u32) -> bool) {
        let mut state = 0u32;
        for (i, &b) in text.iter().enumerate() {
            loop {
                if let Some(next) = self.go(state, b) {
                    state = next;
                    break;
                }
                if state == 0 {
                    break;
                }
                state = self.nodes[state as usize].fail;
            }
            let mut node = if self.nodes[state as usize].out_len > 0 {
                state
            } else {
                self.nodes[state as usize].dict
            };
            while node != NONE {
                let n = &self.nodes[node as usize];
                for &p in &self.outs[n.out_start as usize..(n.out_start + n.out_len) as usize] {
                    if !hit(i + 1, p) {
                        return;
                    }
                }
                node = n.dict;
            }
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn naive(patterns: &[&str], text: &str) -> Vec<(usize, u32)> {
        let mut v = Vec::new();
        for end in 1..=text.len() {
            for (id, p) in patterns.iter().enumerate() {
                if !p.is_empty() && text.as_bytes()[..end].ends_with(p.as_bytes()) {
                    v.push((end, id as u32));
                }
            }
        }
        v
    }

    fn run(patterns: &[&str], text: &str) -> Vec<(usize, u32)> {
        let a = Automaton::new(patterns.iter().map(|p| p.as_bytes()));
        let mut v = Vec::new();
        a.scan(text.as_bytes(), |e, p| {
            v.push((e, p));
            true
        });
        v.sort();
        v
    }

    #[test]
    fn classic_example() {
        let p = ["he", "she", "his", "hers"];
        assert_eq!(run(&p, "ushers"), naive(&p, "ushers"));
        assert_eq!(run(&p, "ushers").len(), 3);
    }

    #[test]
    fn overlapping_nested_and_duplicate_patterns() {
        let p = ["a", "aa", "aaa", "ab", "b", "a", "bab"];
        for t in ["aaaa", "abab", "babab", "", "x", "aabaab"] {
            assert_eq!(run(&p, t), naive(&p, t), "{t}");
        }
    }

    #[test]
    fn matches_the_naive_search_on_random_input() {
        let mut s = 0x1234_5678_9ABC_DEF0u64;
        let mut next = || {
            s = s
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            (s >> 33) as usize
        };
        for _ in 0..300 {
            let alphabet = b"abc";
            let pats: Vec<String> = (0..(next() % 8 + 1))
                .map(|_| {
                    (0..(next() % 5 + 1))
                        .map(|_| alphabet[next() % 3] as char)
                        .collect()
                })
                .collect();
            let refs: Vec<&str> = pats.iter().map(String::as_str).collect();
            let text: String = (0..(next() % 60))
                .map(|_| alphabet[next() % 3] as char)
                .collect();
            assert_eq!(run(&refs, &text), naive(&refs, &text), "{refs:?} {text}");
        }
    }

    #[test]
    fn binary_and_utf8_bytes_work() {
        let p = ["é", "日本", "\u{0}a"];
        let t = "x日本é\u{0}a";
        assert_eq!(run(&p, t), naive(&p, t));
    }

    #[test]
    fn scan_can_stop_early() {
        let a = Automaton::new(["a".as_bytes()]);
        let mut n = 0;
        a.scan(b"aaaa", |_, _| {
            n += 1;
            n < 2
        });
        assert_eq!(n, 2);
    }

    #[test]
    fn known_false_a_prefix_or_a_different_byte_is_not_a_hit() {
        let p = ["acme"];
        assert!(run(&p, "acm acne ac me").is_empty());
    }
}

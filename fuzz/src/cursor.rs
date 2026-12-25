//! A tiny reader that splits one fuzz input into parts. No `arbitrary`, so a corpus file is a
//! plain byte string that a person can build by hand.

pub struct Cursor<'a> {
    rest: &'a [u8],
}

impl<'a> Cursor<'a> {
    pub fn new(data: &'a [u8]) -> Self {
        Self { rest: data }
    }

    pub fn u8(&mut self) -> u8 {
        match self.rest.split_first() {
            Some((b, tail)) => {
                self.rest = tail;
                *b
            }
            None => 0,
        }
    }

    pub fn u16(&mut self) -> u16 {
        u16::from_be_bytes([self.u8(), self.u8()])
    }

    /// The next `n` bytes, or what is left.
    pub fn take(&mut self, n: usize) -> &'a [u8] {
        let n = n.min(self.rest.len());
        let (head, tail) = self.rest.split_at(n);
        self.rest = tail;
        head
    }

    /// A part with a one byte length in front, cut to `max` bytes.
    pub fn small(&mut self, max: u8) -> &'a [u8] {
        let n = self.u8().min(max);
        self.take(usize::from(n))
    }

    /// A part with a two byte length in front.
    pub fn part(&mut self) -> &'a [u8] {
        let n = usize::from(self.u16());
        self.take(n)
    }

    /// Everything that is left.
    pub fn rest(&mut self) -> &'a [u8] {
        std::mem::take(&mut self.rest)
    }
}

/// A part of the input as text. Bytes that are not UTF-8 become U+FFFD, as a page is read.
pub fn lossy(b: &[u8]) -> String {
    String::from_utf8_lossy(b).into_owned()
}

/// Appends a part with a two byte length in front. For the seed generator.
pub fn push_part(out: &mut Vec<u8>, part: &[u8]) {
    let n = u16::try_from(part.len()).unwrap_or(u16::MAX);
    out.extend_from_slice(&n.to_be_bytes());
    out.extend_from_slice(&part[..usize::from(n)]);
}

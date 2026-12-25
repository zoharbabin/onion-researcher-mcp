//! Packet framing (RFC 9580 section 4.2), scalars and multiprecision integers (section 3).

use super::{Error, MAX_PACKETS};

pub(super) const TAG_SIGNATURE: u8 = 2;
pub(super) const TAG_PUBLIC_KEY: u8 = 6;
pub(super) const TAG_USER_ID: u8 = 13;
pub(super) const TAG_PUBLIC_SUBKEY: u8 = 14;
pub(super) const TAG_USER_ATTRIBUTE: u8 = 17;
pub(super) const TAG_MARKER: u8 = 10;
pub(super) const TAG_TRUST: u8 = 12;

/// One packet: its type and its body, without the header.
#[derive(Debug, Clone, Copy)]
pub(super) struct Packet<'a> {
    pub tag: u8,
    pub body: &'a [u8],
}

/// Splits `data` into packets. Both header formats of section 4.2 are read. Partial body lengths
/// and the indefinite length of the legacy format are refused: they exist for streams of data
/// packets, and no key or signature packet uses them.
pub(super) fn packets(data: &[u8]) -> Result<Vec<Packet<'_>>, Error> {
    let mut out = Vec::new();
    let mut r = Reader::new(data);
    while !r.is_empty() {
        if out.len() >= MAX_PACKETS {
            return Err(Error::BadPacket);
        }
        let first = r.u8()?;
        if first & 0x80 == 0 {
            return Err(Error::BadPacket);
        }
        let (tag, len) = if first & 0x40 != 0 {
            let tag = first & 0x3f;
            let b0 = r.u8()?;
            let len = match b0 {
                0..=191 => usize::from(b0),
                192..=223 => ((usize::from(b0) - 192) << 8) + usize::from(r.u8()?) + 192,
                255 => usize::try_from(r.u32()?).map_err(|_| Error::BadPacket)?,
                // 224 to 254: a partial body length.
                _ => return Err(Error::BadPacket),
            };
            (tag, len)
        } else {
            let tag = (first >> 2) & 0x0f;
            let len = match first & 3 {
                0 => usize::from(r.u8()?),
                1 => usize::from(r.u16()?),
                2 => usize::try_from(r.u32()?).map_err(|_| Error::BadPacket)?,
                _ => return Err(Error::BadPacket),
            };
            (tag, len)
        };
        out.push(Packet {
            tag,
            body: r.bytes(len)?,
        });
    }
    Ok(out)
}

/// A cursor over bytes. Every read is bounded and says `Truncated` at the end.
pub(super) struct Reader<'a> {
    data: &'a [u8],
}

impl<'a> Reader<'a> {
    pub(super) const fn new(data: &'a [u8]) -> Self {
        Self { data }
    }

    pub(super) const fn is_empty(&self) -> bool {
        self.data.is_empty()
    }

    pub(super) fn bytes(&mut self, n: usize) -> Result<&'a [u8], Error> {
        if n > self.data.len() {
            return Err(Error::Truncated);
        }
        let (head, tail) = self.data.split_at(n);
        self.data = tail;
        Ok(head)
    }

    pub(super) fn u8(&mut self) -> Result<u8, Error> {
        self.bytes(1)?.first().copied().ok_or(Error::Truncated)
    }

    pub(super) fn u16(&mut self) -> Result<u16, Error> {
        let b: [u8; 2] = self.bytes(2)?.try_into().map_err(|_| Error::Truncated)?;
        Ok(u16::from_be_bytes(b))
    }

    pub(super) fn u32(&mut self) -> Result<u32, Error> {
        let b: [u8; 4] = self.bytes(4)?.try_into().map_err(|_| Error::Truncated)?;
        Ok(u32::from_be_bytes(b))
    }

    /// A multiprecision integer (section 3.2): a 2-octet bit count, then the octets. The bit
    /// count has to be exact: the first octet is not zero and holds the top bit. Returns the
    /// octets and the bit count. A zero-length integer is refused: no field read here is zero.
    pub(super) fn mpi(&mut self) -> Result<(&'a [u8], u32), Error> {
        let bits = u32::from(self.u16()?);
        if bits == 0 {
            return Err(Error::BadPacket);
        }
        let octets =
            self.bytes(usize::try_from(bits.div_ceil(8)).map_err(|_| Error::BadPacket)?)?;
        let top = octets.first().copied().ok_or(Error::BadPacket)?;
        let full = u32::try_from(octets.len() - 1).map_err(|_| Error::BadPacket)?;
        let exact = full * 8 + (8 - top.leading_zeros());
        if top == 0 || exact != bits {
            return Err(Error::BadPacket);
        }
        Ok((octets, bits))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn headers_of_both_formats_give_the_same_packet() {
        let body = [7u8; 10];
        let cases: Vec<Vec<u8>> = vec![
            // New format, one octet length.
            [&[0xC0 | TAG_SIGNATURE, 10][..], &body].concat(),
            // New format, five octet length. The two octet form is tested below.
            [&[0xC0 | TAG_SIGNATURE, 255, 0, 0, 0, 10][..], &body].concat(),
            // Legacy, one, two and four octet lengths.
            [&[0x80 | (TAG_SIGNATURE << 2), 10][..], &body].concat(),
            [&[0x80 | (TAG_SIGNATURE << 2) | 1, 0, 10][..], &body].concat(),
            [&[0x80 | (TAG_SIGNATURE << 2) | 2, 0, 0, 0, 10][..], &body].concat(),
        ];
        for c in cases {
            let p = packets(&c).unwrap();
            assert_eq!(p.len(), 1, "{c:?}");
            assert_eq!(p[0].tag, TAG_SIGNATURE);
            assert_eq!(p[0].body, body);
        }
        // Two octet length: 200 octets is 192 + 8 = [192, 8].
        let long = vec![1u8; 200];
        let c = [&[0xC0 | TAG_USER_ID, 192, 8][..], &long].concat();
        assert_eq!(packets(&c).unwrap()[0].body.len(), 200);
    }

    #[test]
    fn broken_framing_is_refused() {
        let table: [(&str, Vec<u8>, Error); 7] = [
            ("high bit clear", vec![0x42, 1, 0], Error::BadPacket),
            ("partial length", vec![0xC0 | 11, 224, 0], Error::BadPacket),
            (
                "legacy indefinite",
                vec![0x80 | (6 << 2) | 3, 1],
                Error::BadPacket,
            ),
            ("body cut", vec![0xC0 | 2, 5, 1, 2], Error::Truncated),
            ("length cut", vec![0xC0 | 2, 255, 0, 0], Error::Truncated),
            ("header cut", vec![0xC0 | 2], Error::Truncated),
            (
                "huge length",
                vec![0xC0 | 2, 255, 0xff, 0xff, 0xff, 0xff],
                Error::Truncated,
            ),
        ];
        for (name, data, want) in table {
            assert_eq!(packets(&data).unwrap_err(), want, "{name}");
        }
    }

    #[test]
    fn too_many_packets_are_refused() {
        let one = [0xC0 | TAG_MARKER, 0];
        let data: Vec<u8> = one
            .iter()
            .copied()
            .cycle()
            .take(2 * (MAX_PACKETS + 1))
            .collect();
        assert_eq!(packets(&data).unwrap_err(), Error::BadPacket);
        assert_eq!(
            packets(&data[..2 * MAX_PACKETS]).unwrap().len(),
            MAX_PACKETS
        );
    }

    #[test]
    fn mpi_needs_an_exact_bit_count() {
        // (bytes, ok)
        let table: [(&[u8], bool); 8] = [
            (&[0, 1, 1], true),
            (&[0, 9, 1, 0xFF], true),
            (&[0, 8, 0xFF], true),
            (&[0, 2, 1], false),
            (&[0, 0], false),
            (&[0, 8, 0], false),
            (&[0, 16, 0, 1], false),
            (&[0, 16, 1], false),
        ];
        for (data, ok) in table {
            assert_eq!(Reader::new(data).mpi().is_ok(), ok, "{data:?}");
        }
    }
}

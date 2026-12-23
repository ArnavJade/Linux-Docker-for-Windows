//! The part of the protobuf wire format that containerd's messages use: varints and
//! length-delimited fields. Messages are read and written by field number.
use crate::{INVALID_ARGUMENT, Res, Status};
use std::collections::BTreeMap;
use std::time::{SystemTime, UNIX_EPOCH};

/// A message being written. As in proto3, zero numbers and empty strings are left out.
#[derive(Default)]
pub struct Enc(pub Vec<u8>);

impl Enc {
    pub fn new() -> Enc {
        Enc::default()
    }

    fn varint(&mut self, mut v: u64) {
        while v >= 0x80 {
            self.0.push(v as u8 | 0x80);
            v >>= 7;
        }
        self.0.push(v as u8);
    }

    pub fn num(mut self, field: u32, v: u64) -> Enc {
        if v != 0 {
            self.varint(u64::from(field) << 3);
            self.varint(v);
        }
        self
    }

    /// A length-delimited field, also when it is empty (elements, sub-messages).
    pub fn item(mut self, field: u32, b: &[u8]) -> Enc {
        self.varint(u64::from(field) << 3 | 2);
        self.varint(b.len() as u64);
        self.0.extend_from_slice(b);
        self
    }

    pub fn bytes(self, field: u32, b: &[u8]) -> Enc {
        if b.is_empty() {
            self
        } else {
            self.item(field, b)
        }
    }

    pub fn str(self, field: u32, s: &str) -> Enc {
        self.bytes(field, s.as_bytes())
    }

    pub fn msg(self, field: u32, m: Enc) -> Enc {
        self.item(field, &m.0)
    }

    pub fn map(mut self, field: u32, m: &BTreeMap<String, String>) -> Enc {
        for (k, v) in m {
            self = self.msg(field, Enc::new().str(1, k).str(2, v));
        }
        self
    }

    /// google.protobuf.Timestamp
    pub fn time(self, field: u32, t: SystemTime) -> Enc {
        let d = t.duration_since(UNIX_EPOCH).unwrap_or_default();
        let t = Enc::new().num(1, d.as_secs());
        self.msg(field, t.num(2, d.subsec_nanos().into()))
    }

    /// google.protobuf.Any
    pub fn any(self, field: u32, ty: &str, value: &[u8]) -> Enc {
        self.msg(field, Enc::new().str(1, ty).bytes(2, value))
    }
}

enum Val<'a> {
    Num(u64),
    Bytes(&'a [u8]),
}

/// A parsed message.
pub struct Msg<'a>(Vec<(u64, Val<'a>)>);

fn varint(b: &mut &[u8]) -> Option<u64> {
    let mut v = 0;
    for i in 0..10 {
        let (&x, rest) = b.split_first()?;
        *b = rest;
        v |= u64::from(x & 0x7f) << (7 * i);
        if x < 0x80 {
            return Some(v);
        }
    }
    None
}

fn take<'a>(b: &mut &'a [u8], n: usize) -> Option<&'a [u8]> {
    let (a, rest) = b.split_at_checked(n)?;
    *b = rest;
    Some(a)
}

fn field<'a>(b: &mut &'a [u8]) -> Option<(u64, Val<'a>)> {
    let key = varint(b)?;
    let v = match key & 7 {
        0 => Val::Num(varint(b)?),
        1 => Val::Bytes(take(b, 8)?),
        2 => {
            let n = varint(b)?;
            Val::Bytes(take(b, usize::try_from(n).ok()?)?)
        }
        5 => Val::Bytes(take(b, 4)?),
        _ => return None,
    };
    Some((key >> 3, v))
}

impl<'a> Msg<'a> {
    pub fn parse(mut b: &'a [u8]) -> Res<Msg<'a>> {
        let mut out = Vec::new();
        while !b.is_empty() {
            let f = field(&mut b);
            out.push(f.ok_or_else(|| Status(INVALID_ARGUMENT, "bad protobuf message".into()))?);
        }
        Ok(Msg(out))
    }

    pub fn num(&self, field: u64) -> u64 {
        let mut all = self.0.iter().rev();
        all.find_map(|(f, v)| match v {
            Val::Num(n) if *f == field => Some(*n),
            _ => None,
        })
        .unwrap_or(0)
    }

    /// All elements of a repeated string, bytes or message field.
    pub fn all(&self, field: u64) -> impl Iterator<Item = &'a [u8]> {
        self.0.iter().filter_map(move |(f, v)| match v {
            Val::Bytes(b) if *f == field => Some(*b),
            _ => None,
        })
    }

    pub fn bytes(&self, field: u64) -> &'a [u8] {
        self.all(field).last().unwrap_or_default()
    }

    pub fn str(&self, field: u64) -> String {
        String::from_utf8_lossy(self.bytes(field)).into_owned()
    }

    pub fn msg(&self, field: u64) -> Res<Msg<'a>> {
        Msg::parse(self.bytes(field))
    }

    pub fn map(&self, field: u64) -> Res<BTreeMap<String, String>> {
        self.all(field)
            .map(|e| Msg::parse(e).map(|e| (e.str(1), e.str(2))))
            .collect()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn wire_format() {
        // the examples of protobuf's encoding guide
        assert_eq!(Enc::new().num(1, 150).0, [8, 0x96, 1]);
        assert_eq!(Enc::new().str(2, "testing").0, *b"\x12\x07testing");
        assert!(Enc::new().num(1, 0).str(2, "").0.is_empty());
        let labels = BTreeMap::from([("a".to_string(), "b".to_string()), ("c".into(), "".into())]);
        let m = Enc::new().num(1, u64::MAX).map(3, &labels).item(4, b"");
        let m = m.item(4, b"x").any(5, "T", b"v").0;
        let p = Msg::parse(&m).unwrap();
        assert_eq!(p.num(1), u64::MAX);
        assert_eq!((p.num(2), p.str(2)), (0, String::new()));
        assert_eq!(p.map(3).unwrap(), labels);
        assert_eq!(p.all(4).collect::<Vec<_>>(), [&b""[..], b"x"]);
        assert_eq!(p.msg(5).unwrap().str(1), "T");
        for bad in [
            &b"\x12\x07test"[..],
            b"\x08",
            b"\x0b",
            b"\x12\xff\xff\xff\xff\xff\xff\xff\xff\xff\x01",
        ] {
            assert!(Msg::parse(bad).is_err());
        }
    }
}

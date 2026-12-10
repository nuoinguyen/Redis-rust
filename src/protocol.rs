use bytes::{Buf, BytesMut};

pub const MAX_FRAME: usize = 8 * 1024 * 1024;
const MAX_ARGS: usize = 128;
const MAX_LINE: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    Simple(String), Error(String), Integer(i64), Bulk(Option<Vec<u8>>), Array(Vec<Reply>),
}
impl Reply {
    pub fn encode(self) -> Vec<u8> {
        match self {
            Self::Simple(s) => format!("+{s}\r\n").into_bytes(),
            Self::Error(s) => format!("-{}\r\n", s.replace('\r', " ").replace('\n', " ")).into_bytes(),
            Self::Integer(n) => format!(":{n}\r\n").into_bytes(),
            Self::Array(items) => { let mut out = format!("*{}\r\n", items.len()).into_bytes(); for item in items { out.extend(item.encode()); } out }
            Self::Bulk(None) => b"$-1\r\n".to_vec(),
            Self::Bulk(Some(v)) => {
                let mut out = format!("${}\r\n", v.len()).into_bytes();
                out.extend(v); out.extend(b"\r\n"); out
            }
        }
    }
}

fn number(buf: &[u8], at: usize, prefix: u8) -> Result<Option<(usize, usize)>, &'static str> {
    if at == buf.len() { return Ok(None); }
    if buf[at] != prefix { return Err("expected RESP array/bulk string"); }
    let tail = &buf[at+1..];
    let header = &tail[..tail.len().min(MAX_LINE + 2)];
    let Some(end) = header.windows(2).position(|w| w == b"\r\n") else {
        return if tail.len() >= MAX_LINE + 2 { Err("length header too long") } else { Ok(None) };
    };
    if end == 0 || end > MAX_LINE || !tail[..end].iter().all(u8::is_ascii_digit) { return Err("invalid length"); }
    let n = std::str::from_utf8(&tail[..end]).map_err(|_| "invalid length")?.parse::<usize>().map_err(|_| "length overflow")?;
    Ok(Some((n, at+1+end+2)))
}

// Decode one RESP2 command. No allocation of payloads until a full frame is present.
pub fn decode(buf: &mut BytesMut) -> Result<Option<Vec<Vec<u8>>>, &'static str> {
    let Some((count, mut at)) = number(buf, 0, b'*')? else { return Ok(None); };
    if count == 0 || count > MAX_ARGS { return Err("invalid argument count"); }
    let mut ranges = Vec::with_capacity(count);
    for _ in 0..count {
        let Some((len, start)) = number(buf, at, b'$')? else { return Ok(None); };
        let end = start.checked_add(len).ok_or("length overflow")?;
        at = end.checked_add(2).ok_or("length overflow")?;
        if at > MAX_FRAME { return Err("request too large"); }
        if at > buf.len() { return Ok(None); }
        if &buf[end..at] != b"\r\n" { return Err("invalid bulk terminator"); }
        ranges.push(start..end);
    }
    if ranges[0].len() > 64 { return Err("command name too long"); }
    let args = ranges.into_iter().map(|r| buf[r].to_vec()).collect();
    buf.advance(at);
    Ok(Some(args))
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn fragmented_and_pipelined() {
        let mut b = BytesMut::from(&b"*2\r\n$3\r\nGET\r\n$3\r\na"[..]);
        assert_eq!(decode(&mut b).unwrap(), None);
        b.extend_from_slice(b"\0b\r\n*1\r\n$4\r\nPING\r\n");
        assert_eq!(decode(&mut b).unwrap().unwrap(), vec![b"GET".to_vec(), b"a\0b".to_vec()]);
        assert_eq!(decode(&mut b).unwrap().unwrap(), vec![b"PING".to_vec()]);
        assert!(b.is_empty());
    }
    #[test] fn malformed_and_oversize() {
        for input in [b"*1\r\n$999999999999\r\n".as_slice(), b"*1\r\n$1\r\nxZZ", b"*-1\r\n"] {
            assert!(decode(&mut BytesMut::from(input)).is_err());
        }
    }
}

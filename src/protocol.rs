use bytes::{Buf, Bytes, BytesMut};
use std::io::Write;

pub const MAX_FRAME: usize = 8 * 1024 * 1024;
const MAX_ARGS: usize = 128;
const MAX_LINE: usize = 32;

#[derive(Debug, PartialEq, Eq)]
pub enum Reply {
    Simple(String), Error(String), Integer(i64), Bulk(Option<Vec<u8>>), SharedBulk(Bytes), Array(Vec<Reply>),
}
impl Reply {
    pub fn shared_bulk(value:Option<Bytes>)->Self {match value {Some(v)=>Self::SharedBulk(v),None=>Self::Bulk(None)}}
    pub fn encode(self) -> Vec<u8> {
        let mut out=Vec::with_capacity(self.encoded_len());
        self.append(&mut out);
        out
    }
    fn digits(mut n:usize)->usize {
        let mut count=1;while n>=10 {n/=10;count+=1;}count
    }
    fn encoded_len(&self)->usize {
        match self {
            Self::Simple(s)|Self::Error(s)=>s.len()+3,
            Self::Integer(n)=>n.to_string().len()+3,
            Self::Bulk(None)=>5,
            Self::Bulk(Some(v))=>Self::digits(v.len())+v.len()+5,
            Self::SharedBulk(v)=>Self::digits(v.len())+v.len()+5,
            Self::Array(items)=>Self::digits(items.len())+3+items.iter().map(Self::encoded_len).sum::<usize>(),
        }
    }
    fn append(self,out:&mut Vec<u8>) {
        match self {
            Self::Simple(s)=>{out.push(b'+');out.extend(s.as_bytes());out.extend(b"\r\n");},
            Self::Error(s)=>{out.push(b'-');out.extend(s.bytes().map(|b|if b==b'\r'||b==b'\n'{b' '}else{b}));out.extend(b"\r\n");},
            Self::Integer(n)=>{write!(out,":{n}\r\n").expect("Vec write cannot fail");},
            Self::Array(items)=>{write!(out,"*{}\r\n",items.len()).expect("Vec write cannot fail");for item in items {item.append(out);}},
            Self::Bulk(None)=>out.extend(b"$-1\r\n"),
            Self::SharedBulk(v)=>{
                write!(out,"${}\r\n",v.len()).expect("Vec write cannot fail");
                out.extend_from_slice(&v);out.extend(b"\r\n");
            }
            Self::Bulk(Some(v))=>{
                write!(out,"${}\r\n",v.len()).expect("Vec write cannot fail");
                out.extend_from_slice(&v);out.extend(b"\r\n");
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
    let mut ranges=[(0usize,0usize);MAX_ARGS];
    for range in ranges.iter_mut().take(count) {
        let Some((len, start)) = number(buf, at, b'$')? else { return Ok(None); };
        let end = start.checked_add(len).ok_or("length overflow")?;
        at = end.checked_add(2).ok_or("length overflow")?;
        if at > MAX_FRAME { return Err("request too large"); }
        if at > buf.len() { return Ok(None); }
        if &buf[end..at] != b"\r\n" { return Err("invalid bulk terminator"); }
        *range=(start,end);
    }
    if ranges[0].1-ranges[0].0 > 64 { return Err("command name too long"); }
    let args = ranges[..count].iter().map(|&(start,end)| buf[start..end].to_vec()).collect();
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
    #[test] fn nested_binary_reply_encoding() {
        let reply=Reply::Array(vec![Reply::Integer(i64::MIN),Reply::Bulk(Some(b"a\0b".to_vec())),Reply::Bulk(None),
            Reply::Array(vec![Reply::Simple("OK".into()),Reply::Error("bad\r\nline".into())])]);
        let expected=b"*4\r\n:-9223372036854775808\r\n$3\r\na\0b\r\n$-1\r\n*2\r\n+OK\r\n-bad  line\r\n";
        assert_eq!(reply.encoded_len(),expected.len());assert_eq!(reply.encode(),expected);
    }
    #[test] fn shared_bulk_preserves_wire_format() {
        let bytes=Bytes::from_static(b"a\0b");
        assert_eq!(Reply::shared_bulk(Some(bytes)).encode(),b"$3\r\na\0b\r\n");
        assert_eq!(Reply::shared_bulk(None).encode(),b"$-1\r\n");
    }
    #[test] fn malformed_and_oversize() {
        for input in [b"*1\r\n$999999999999\r\n".as_slice(), b"*1\r\n$1\r\nxZZ", b"*-1\r\n"] {
            assert!(decode(&mut BytesMut::from(input)).is_err());
        }
    }
}

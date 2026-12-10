use bytes::{Bytes, BytesMut};
use std::io::Write;

pub const MAX_FRAME: usize = 8 * 1024 * 1024;
const MAX_ARGS: usize = 128;
const MAX_LINE: usize = 32;
pub const MAX_COMMAND_TOKEN:usize=64;
/// Normalize a command or option into caller-owned stack storage. Oversized
/// tokens cannot match any supported command/option and map to an empty slice.
pub fn uppercase_token<'a>(input:&[u8],scratch:&'a mut [u8;MAX_COMMAND_TOKEN])->&'a [u8]{
    if input.len()>scratch.len(){return &scratch[..0];}
    let out=&mut scratch[..input.len()];
    out.copy_from_slice(input);
    out.make_ascii_uppercase();
    out
}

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
    /// For large replies, keep payloads in separate immutable buffers.
    /// Small replies use the existing compact contiguous representation.
    pub fn wire_segments(self)->Vec<Bytes>{
        if self.encoded_len()<=8192 {return vec![Bytes::from(self.encode())];}
        let mut segments=Vec::new();
        let mut scratch=Vec::new();
        self.segment(&mut segments,&mut scratch);
        Self::flush_segment(&mut segments,&mut scratch);
        segments
    }
    fn flush_segment(out:&mut Vec<Bytes>,scratch:&mut Vec<u8>){
        if !scratch.is_empty(){out.push(Bytes::from(std::mem::take(scratch)));}
    }
    fn reserve_segment(out:&mut Vec<Bytes>,scratch:&mut Vec<u8>,additional:usize){
        if scratch.len().saturating_add(additional)>8192{Self::flush_segment(out,scratch);}
    }
    fn segment(self,out:&mut Vec<Bytes>,scratch:&mut Vec<u8>){
        match self {
            Self::Array(items)=>{
                Self::reserve_segment(out,scratch,Self::digits(items.len())+3);
                write!(scratch,"*{}\r\n",items.len()).expect("Vec write cannot fail");
                for item in items {item.segment(out,scratch);}
            }
            Self::SharedBulk(v) if v.len().saturating_add(Self::digits(v.len())+5)>8192=>Self::bulk_segments(v,out,scratch),
            Self::Bulk(Some(v)) if v.len().saturating_add(Self::digits(v.len())+5)>8192=>Self::bulk_segments(Bytes::from(v),out,scratch),
            other=>{
                let size=other.encoded_len();
                if size>8192{
                    Self::flush_segment(out,scratch);
                    out.push(Bytes::from(other.encode()));
                }else{
                    Self::reserve_segment(out,scratch,size);
                    other.append(scratch);
                }
            }
        }
    }
    fn bulk_segments(v:Bytes,out:&mut Vec<Bytes>,scratch:&mut Vec<u8>){
        Self::reserve_segment(out,scratch,Self::digits(v.len())+3);
        write!(scratch,"${}\r\n",v.len()).expect("Vec write cannot fail");
        Self::flush_segment(out,scratch);
        out.push(v);
        scratch.extend_from_slice(b"\r\n");
    }
    fn digits(mut n:usize)->usize {
        let mut count=1;while n>=10 {n/=10;count+=1;}count
    }
    fn signed_digits(n:i64)->usize{
        let mut magnitude=n.unsigned_abs();
        let mut count=if n<0{2}else{1};
        while magnitude>=10{magnitude/=10;count+=1;}
        count
    }
    fn encoded_len(&self)->usize {
        match self {
            Self::Simple(s)|Self::Error(s)=>s.len()+3,
            Self::Integer(n)=>Self::signed_digits(*n)+3,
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

/// Per-connection incremental decoder. Offsets are relative to the current
/// unconsumed frame; callers may append but must not otherwise mutate the buffer.
pub struct Decoder {
    count: Option<usize>,
    at: usize,
    completed: usize,
    ranges: [(usize,usize);MAX_ARGS],
    pending: Option<(usize,usize,usize)>,
}
impl Default for Decoder {
    fn default()->Self {Self{count:None,at:0,completed:0,ranges:[(0,0);MAX_ARGS],pending:None}}
}
impl Decoder {
    /// Parse immutable slices of exactly one completed frame. These slices are
    /// transient: consumers must compact any payload retained beyond the
    /// request, because a slice can pin the entire receive allocation.
    pub fn decode_shared(&mut self,buf:&mut BytesMut)->Result<Option<Vec<Bytes>>, &'static str>{
        if self.count.is_none() {
            let Some((count,at))=number(buf,0,b'*')? else{return Ok(None)};
            if count==0 || count>MAX_ARGS {return Err("invalid argument count");}
            self.count=Some(count);self.at=at;
        }
        let count=self.count.expect("count initialized");
        while self.completed<count {
            let (start,end,next)=match self.pending {
                Some(p)=>p,
                None=>{
                    let Some((len,start))=number(buf,self.at,b'$')? else{return Ok(None)};
                    if self.completed==0 && len>MAX_COMMAND_TOKEN {return Err("command name too long");}
                    let end=start.checked_add(len).ok_or("length overflow")?;
                    let next=end.checked_add(2).ok_or("length overflow")?;
                    if next>MAX_FRAME{return Err("request too large");}
                    let p=(start,end,next);self.pending=Some(p);p
                }
            };
            if next>buf.len(){return Ok(None);}
            if &buf[end..next]!=b"\r\n"{return Err("invalid bulk terminator");}
            self.ranges[self.completed]=(start,end);
            self.completed+=1;self.at=next;self.pending=None;
        }
        let frame=buf.split_to(self.at).freeze();
        let args=self.ranges[..count].iter().map(|&(s,e)|frame.slice(s..e)).collect();
        self.count=None;self.at=0;self.completed=0;self.pending=None;
        Ok(Some(args))
    }
    /// Compatibility helper for callers that require independent owned vectors.
    pub fn decode(&mut self,buf:&mut BytesMut)->Result<Option<Vec<Vec<u8>>>, &'static str>{
        Ok(self.decode_shared(buf)?.map(|args|args.into_iter().map(|a|a.to_vec()).collect()))
    }
}
/// Stateless compatibility helper for callers that do not retain decoder state.
pub fn decode(buf:&mut BytesMut)->Result<Option<Vec<Vec<u8>>>, &'static str>{
    Decoder::default().decode(buf)
}

#[cfg(test)]
mod tests {
    use super::*;
    #[test] fn bounded_token_normalization(){
        let mut scratch=[0;MAX_COMMAND_TOKEN];
        for input in [b"gEt".as_slice(),b"pSeTeX",b"",b"\xffa",b"keEpTtL"]{
            assert_eq!(uppercase_token(input,&mut scratch),input.to_ascii_uppercase());
        }
        assert_eq!(uppercase_token(&[b'a';64],&mut scratch),&[b'A';64]);
        assert!(uppercase_token(&[b'a';65],&mut scratch).is_empty());
        assert_eq!(uppercase_token(b"nx",&mut scratch),b"NX");
    }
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
    #[test] fn incremental_byte_fragments_and_pipeline() {
        let wire=b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$4\r\na\0bc\r\n*1\r\n$4\r\nPING\r\n";
        let mut buffer=BytesMut::new();let mut decoder=Decoder::default();let mut frames=Vec::new();
        for byte in wire {buffer.extend_from_slice(&[*byte]);if let Some(frame)=decoder.decode(&mut buffer).unwrap(){frames.push(frame);}}
        assert_eq!(frames,vec![vec![b"SET".to_vec(),b"k".to_vec(),b"a\0bc".to_vec()],vec![b"PING".to_vec()]]);
        assert!(buffer.is_empty());
    }
    #[test] fn incremental_retains_completed_args() {
        let mut buffer=BytesMut::from(&b"*2\r\n$3\r\nGET\r\n$5\r\na"[..]);
        let mut decoder=Decoder::default();
        assert!(decoder.decode(&mut buffer).unwrap().is_none());
        assert_eq!(decoder.completed,1);assert!(decoder.pending.is_some());
        buffer.extend_from_slice(b"bcde\r\n");
        assert_eq!(decoder.decode(&mut buffer).unwrap().unwrap()[1],b"abcde");
    }
    #[test] fn segmented_response_preserves_bytes_and_shared_payload() {
        let payload=Bytes::from(vec![42;16384]);let ptr=payload.as_ptr();
        let segments=Reply::Array(vec![Reply::SharedBulk(payload.clone()),Reply::Bulk(None),Reply::Integer(-7)]).wire_segments();
        assert!(segments.iter().any(|s|s.as_ptr()==ptr));
        let actual:Vec<u8>=segments.iter().flat_map(|s|s.iter().copied()).collect();
        assert_eq!(actual,Reply::Array(vec![Reply::SharedBulk(payload),Reply::Bulk(None),Reply::Integer(-7)]).encode());
    }
    #[test] fn coalesced_response_segments_preserve_wire_and_ownership(){
        fn make(payload:&Bytes)->Reply{
            let mut items:Vec<_>=(0..128).map(|i|Reply::Array(vec![Reply::Integer(i),Reply::Bulk(None),Reply::SharedBulk(Bytes::from_static(b"abc"))])).collect();
            items.push(Reply::SharedBulk(payload.clone()));
            items.push(Reply::Bulk(Some(vec![0;8192])));
            items.push(Reply::Bulk(Some(vec![3;8193])));
            items.push(Reply::SharedBulk(payload.clone()));
            items.push(Reply::Integer(i64::MIN));
            Reply::Array(items)
        }
        let payload=Bytes::from(vec![42;65536]);
        let segments=make(&payload).wire_segments();
        assert_eq!(segments.iter().filter(|s|s.as_ptr()==payload.as_ptr()).count(),2);
        assert!(segments.len()<16);
        assert_eq!(segments.iter().flat_map(|s|s.iter().copied()).collect::<Vec<_>>(),make(&payload).encode());
    }
    #[test] fn small_segments_and_integer_bounds(){
        for n in [i64::MIN,i64::MAX,-100,-1,0,1,100]{
            let reply=Reply::Integer(n);let len=reply.encoded_len();assert_eq!(len,reply.encode().len());
        }
        let make=||Reply::Array((0..128).map(|_|Reply::Bulk(Some(vec![5;256]))).collect());
        let segments=make().wire_segments();
        assert!(segments.iter().all(|s|s.len()<=8192));assert!(segments.len()<8);
        assert_eq!(segments.iter().flat_map(|s|s.iter().copied()).collect::<Vec<_>>(),make().encode());
        for size in [8183,8184,8191,8192,8193,8194]{
            let make=||Reply::SharedBulk(Bytes::from(vec![0;size]));
            assert_eq!(make().wire_segments().iter().flat_map(|s|s.iter().copied()).collect::<Vec<_>>(),make().encode());
        }
    }
    #[test] fn shared_request_slices_preserve_pipeline_and_binary_data(){
        let mut buffer=BytesMut::from(&b"*3\r\n$3\r\nSET\r\n$1\r\nk\r\n$4\r\na\0bc\r\n*1\r\n$4\r\nPING\r\n"[..]);
        let original=buffer.as_ptr();
        let mut decoder=Decoder::default();
        let args=decoder.decode_shared(&mut buffer).unwrap().unwrap();
        assert_eq!(args[0].as_ref(),b"SET");
        assert_eq!(args[2].as_ref(),b"a\0bc");
        assert_eq!(args[0].as_ptr(),original.wrapping_add(8));
        let next=decoder.decode_shared(&mut buffer).unwrap().unwrap();
        assert_eq!(next[0].as_ref(),b"PING");
        buffer.extend_from_slice(b"new bytes");
        assert_eq!(args[2].as_ref(),b"a\0bc");
    }
    #[test] fn malformed_and_oversize() {
        for input in [b"*1\r\n$999999999999\r\n".as_slice(), b"*1\r\n$1\r\nxZZ", b"*-1\r\n"] {
            assert!(decode(&mut BytesMut::from(input)).is_err());
        }
    }
}

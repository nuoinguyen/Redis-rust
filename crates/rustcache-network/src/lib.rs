use anyhow::{bail,Result};
use bytes::BytesMut;
use rustcache_protocol::{decode,Reply,MAX_FRAME};
use rustcache_hybrid::Store;
use rustcache_core::Group;
use std::{sync::Arc,time::Duration};
use tokio::{io::{AsyncReadExt,AsyncWriteExt},net::TcpStream,sync::Semaphore,time::{timeout,timeout_at,Instant}};
const IO_TIMEOUT: Duration = Duration::from_secs(30);
pub async fn connection(mut socket: TcpStream, store: Arc<Store>, work: Arc<Semaphore>, password: Option<Arc<Vec<u8>>>, frame_timeout:Duration, group:Option<Group>) -> Result<()> {
    socket.set_nodelay(true)?;
    let mut buffer = BytesMut::with_capacity(8192);
    let mut input = [0u8; 8192];
    let mut authorized = password.is_none();
    let mut frame_started:Option<Instant>=None;
    let mut client_name: Option<Vec<u8>> = None;
    let mut client_info: [Option<Vec<u8>>; 2] = [None,None];
    loop {
        let args = match decode(&mut buffer) {
            Ok(Some(a)) => {frame_started=None;a},
            Ok(None) => {
                if buffer.len() >= MAX_FRAME { bail!("frame limit exceeded"); }
                let limit = (MAX_FRAME-buffer.len()).min(input.len());
                let idle=Instant::now()+IO_TIMEOUT;
                let deadline=if buffer.is_empty(){idle}else{(*frame_started.get_or_insert_with(Instant::now)+frame_timeout).min(idle)};
                let n = timeout_at(deadline, socket.read(&mut input[..limit])).await??;
                if n == 0 { return Ok(()); }
                if buffer.is_empty(){frame_started=Some(Instant::now());}
                buffer.extend_from_slice(&input[..n]); continue;
            }
            Err(_) => { timeout(IO_TIMEOUT, socket.write_all(b"-ERR Protocol error\r\n")).await??; return Ok(()); }
        };
        let cmd = args[0].to_ascii_uppercase();
        let mut quit = false;
        let reply = if cmd == b"QUIT" && args.len()==1 { quit=true; Reply::Simple("OK".into()) }
        else if cmd == b"AUTH" {
            rustcache_security::authenticate(password.as_deref().map(Vec::as_slice),&args,&mut authorized)
        } else if !authorized { Reply::Error("NOAUTH Authentication required".into()) }
        else if cmd == b"CLIENT" {
            match args.as_slice() {
                [_,sub,name] if sub.eq_ignore_ascii_case(b"SETNAME") && name.len()<=256 && name.iter().all(|b| (33..=126).contains(b)) => { client_name=(!name.is_empty()).then(|| name.clone()); Reply::Simple("OK".into()) }
                [_,sub] if sub.eq_ignore_ascii_case(b"GETNAME") => Reply::Bulk(client_name.clone()),
                [_,sub,kind,value] if sub.eq_ignore_ascii_case(b"SETINFO") && value.len()<=256 && kind.eq_ignore_ascii_case(b"LIB-NAME") => {client_info[0]=Some(value.clone()); Reply::Simple("OK".into())},
                [_,sub,kind,value] if sub.eq_ignore_ascii_case(b"SETINFO") && value.len()<=256 && kind.eq_ignore_ascii_case(b"LIB-VER") => {client_info[1]=Some(value.clone()); Reply::Simple("OK".into())},
                _ => Reply::Error("ERR unsupported CLIENT subcommand or argument".into()),
            }
        } else if store.pressure.rejects(if cmd==b"PING" && args.len()>1 && args[1].len()>4096 {b"ECHO"} else {cmd.as_slice()}) {
            Reply::Error("BUSY memory pressure; retry later".into())
        } else if group.as_ref().is_some_and(|_|Group::eligible(&args)) {
            group.as_ref().expect("group enabled").submit(args).await
        } else {
            match work.clone().try_acquire_owned() {
                Ok(permit) => { let store=store.clone(); tokio::task::spawn_blocking(move || { let _permit=permit; rustcache_command::execute(store.as_ref(),&args) }).await? }
                Err(_) => Reply::Error("BUSY server overloaded".into()),
            }
        };
        timeout(IO_TIMEOUT,socket.write_all(&reply.encode())).await??;
        if quit { return Ok(()); }
        if buffer.is_empty() && buffer.capacity() > 64 * 1024 { buffer = BytesMut::with_capacity(8192); }
    }
}

//! Bounded optional group commit for unconditional SET. No success before commit.
use rustcache_protocol::Reply;
use rustcache_hybrid::Store;
use bytes::Bytes;
use std::{sync::Arc,time::Duration};
use tokio::{sync::{mpsc,oneshot},time::{timeout_at,Instant}};
const MAX_VALUE:usize=256*1024;
const QUEUE:usize=32;
const MAX_GROUP:usize=16;
const MAX_BYTES:usize=2*1024*1024;

struct Request {key:Vec<u8>,value:Bytes,reply:oneshot::Sender<Reply>}
#[derive(Clone)]
pub struct Group {tx:mpsc::Sender<Request>}
impl Group {
    pub fn start(store:Arc<Store>,window:Duration)->(Self,tokio::task::JoinHandle<()>) {
        let (tx,rx)=mpsc::channel(QUEUE);
        (Self{tx},tokio::spawn(run(store,rx,window)))
    }
    pub fn eligible(args:&[Vec<u8>])->bool {
        args.len()==3 && args[0].eq_ignore_ascii_case(b"SET") && args[1].len()<=4096 && args[2].len()<=MAX_VALUE
    }
    pub async fn submit(&self,mut args:Vec<Vec<u8>>)->Reply {
        let (tx,rx)=oneshot::channel();
        let value=Bytes::from(args.pop().expect("validated SET value"));
        let key=args.pop().expect("validated SET key");
        if self.tx.try_send(Request{key,value,reply:tx}).is_err() {
            return Reply::Error("BUSY group commit queue full or closed".into());
        }
        // No response timeout: once enqueued the write may commit even if the
        // client disconnects. Returning a false rejection would be misleading.
        rx.await.unwrap_or_else(|_|Reply::Error("ERR group commit outcome unavailable; verify before retry".into()))
    }
}
async fn run(store:Arc<Store>,mut rx:mpsc::Receiver<Request>,window:Duration) {
    let mut pending:Option<Request>=None;
    loop {
        let first=match pending.take(){Some(r)=>r,None=>match rx.recv().await{Some(r)=>r,None=>break}};
        let mut size=first.key.len()+first.value.len();
        let mut group=vec![first];
        let deadline=Instant::now()+window;
        while group.len()<MAX_GROUP {
            let next=match timeout_at(deadline,rx.recv()).await {Ok(Some(r))=>r,_=>break};
            let next_size=next.key.len()+next.value.len();
            if size+next_size>MAX_BYTES {pending=Some(next);break;}
            size+=next_size;group.push(next);
            if Instant::now()>=deadline {break;}
        }
        let mut writes=Vec::with_capacity(group.len());
        let mut replies=Vec::with_capacity(group.len());
        for r in group {writes.push((r.key,r.value));replies.push(r.reply);}
        let db=store.clone();
        let result=tokio::task::spawn_blocking(move||db.group_set(&writes)).await;
        match result {
            Ok(Ok(results))=>{
                for (reply,accepted) in replies.into_iter().zip(results) {
                    let _=reply.send(if accepted {Reply::Simple("OK".into())} else {Reply::Error("ERR logical disk quota exceeded".into())});
                }
            }
            Ok(Err(e))=>{let msg=format!("ERR group commit failed: {e}");for r in replies {let _=r.send(Reply::Error(msg.clone()));}}
            Err(_)=>{for r in replies {let _=r.send(Reply::Error("ERR group commit outcome unavailable; verify before retry".into()));}}
        }
    }
}

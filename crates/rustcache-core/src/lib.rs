//! Bounded optional group commit for unconditional SET. No success before commit.
use rustcache_protocol::Reply;
use rustcache_hybrid::{Backend,Disk,Store};
use bytes::Bytes;
use std::{sync::Arc,time::Duration};
use tokio::{sync::{mpsc,oneshot,Semaphore,OwnedSemaphorePermit},time::{timeout_at,Instant}};
const MAX_VALUE:usize=256*1024;
const QUEUE:usize=32;
const MAX_GROUP:usize=16;
const MAX_BYTES:usize=2*1024*1024;
// Includes queued, pending and executing payloads; not total process RSS.
const ADMITTED_BYTES:usize=8*1024*1024;
#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub enum Collection {Fixed(Duration),Adaptive}
struct Request {
    key:Vec<u8>,value:Bytes,reply:oneshot::Sender<Reply>,
    enqueued:Instant,permit:OwnedSemaphorePermit
}
impl Request {fn size(&self)->usize{self.key.len()+self.value.len()}}
// Drop queued write payloads before returning byte permits on success,
// failure, cancellation or unwinding. The closure captures the whole batch.
struct AdmittedBatch{
    writes:Vec<(Vec<u8>,Bytes)>,
    _permits:Vec<OwnedSemaphorePermit>,
}
impl AdmittedBatch{
    fn execute<T>(self,write:impl FnOnce(&[(Vec<u8>,Bytes)])->T)->T{
        write(&self.writes)
    }
}
pub struct Group<B:Backend=Disk> {tx:mpsc::Sender<Request>,budget:Arc<Semaphore>,store:Arc<Store<B>>}
impl<B:Backend> Clone for Group<B>{
    fn clone(&self)->Self{Self{tx:self.tx.clone(),budget:self.budget.clone(),store:self.store.clone()}}
}
impl<B:Backend+'static> Group<B> {
    pub fn start(store:Arc<Store<B>>,collection:Collection)->(Self,tokio::task::JoinHandle<Result<(),&'static str>>) {
        let (tx,rx)=mpsc::channel(QUEUE);
        let task=tokio::spawn(run(store.clone(),rx,collection));
        (Self{tx,budget:Arc::new(Semaphore::new(ADMITTED_BYTES)),store},task)
    }
    pub fn eligible(args:&[Bytes])->bool {
        args.len()==3 && args[0].eq_ignore_ascii_case(b"SET") && args[1].len()<=4096 && args[2].len()<=MAX_VALUE
    }
    pub async fn submit(&self,args:Vec<Bytes>)->Reply {
        if !Self::eligible(&args){return Reply::Error("ERR invalid grouped SET".into());}
        // Reserve before enqueue and retain through commit, even if a client
        // cancels its response future. Charge one byte for empty key/value.
        let charge=(args[1].len()+args[2].len()).max(1) as u32;
        let permit=match self.budget.clone().try_acquire_many_owned(charge){
            Ok(p)=>p,Err(_)=>{self.store.note_group_admission_rejection();return Reply::Error("BUSY group commit byte budget exhausted".into());}
        };
        // Reserve a queue slot before copying payload. Under saturation,
        // a rejected request does not allocate a detached key/value.
        // Both reservations are RAII-owned until enqueue or early return.
        let slot=match self.tx.try_reserve(){
            Ok(slot)=>slot,
            Err(_)=>{self.store.note_group_admission_rejection();return Reply::Error("BUSY group commit queue full or closed".into());}
        };
        let (tx,rx)=oneshot::channel();
        // Queue owns compact allocations, never a slice into the receive
        // buffer: the byte semaphore must account for retained payloads.
        let value=Bytes::copy_from_slice(&args[2]);
        let key=args[1].to_vec();
        drop(args);
        slot.send(Request{key,value,reply:tx,enqueued:Instant::now(),permit});
        // Once enqueued a write may commit even if the client disconnects.
        rx.await.unwrap_or_else(|_|Reply::Error("ERR group commit outcome unavailable; verify before retry".into()))
    }
}
async fn collect(first:Request,rx:&mut mpsc::Receiver<Request>,pending:&mut Option<Request>,collection:Collection)->Vec<Request>{
    let mut size=first.size();
    let deadline=match collection{Collection::Fixed(w)=>Some(first.enqueued+w),Collection::Adaptive=>None};
    let mut group=vec![first];
    while group.len()<MAX_GROUP {
        // Drain already queued work even when its collection deadline elapsed.
        // Adaptive mode never sleeps to fill a group: the backlog determines
        // batch size, avoiding a timer penalty on a sparse write workload.
        let next=match rx.try_recv(){
            Ok(r)=>r,
            Err(mpsc::error::TryRecvError::Disconnected)=>break,
            Err(mpsc::error::TryRecvError::Empty)=>match deadline{
                Some(d) if Instant::now()<d=>match timeout_at(d,rx.recv()).await{Ok(Some(r))=>r,_=>break},
                _=>break
            }
        };
        let next_size=next.size();
        if size+next_size>MAX_BYTES{*pending=Some(next);break;}
        size+=next_size;group.push(next);
    }
    group
}
async fn run<B:Backend+'static>(store:Arc<Store<B>>,mut rx:mpsc::Receiver<Request>,collection:Collection)->Result<(),&'static str> {
    let mut pending:Option<Request>=None;
    loop {
        let first=match pending.take(){Some(r)=>r,None=>match rx.recv().await{Some(r)=>r,None=>break}};
        let group=collect(first,&mut rx,&mut pending,collection).await;
        let mut writes=Vec::with_capacity(group.len());
        let mut replies=Vec::with_capacity(group.len());
        let mut permits=Vec::with_capacity(group.len());
        let mut wait_ns=0u64;let mut max_ns=0u64;
        let dispatched=Instant::now();
        for r in group {
            let ns=dispatched.duration_since(r.enqueued).as_nanos().min(u64::MAX as u128) as u64;
            wait_ns=wait_ns.saturating_add(ns);max_ns=max_ns.max(ns);
            writes.push((r.key,r.value));replies.push(r.reply);permits.push(r.permit);
        }
        store.note_group_dispatch(writes.len(),wait_ns,max_ns);
        let db=store.clone();
        let batch=AdmittedBatch{writes,_permits:permits};
        let result=tokio::task::spawn_blocking(move||batch.execute(|writes|db.group_set(writes))).await;
        match result {
            Ok(Ok(results)) if results.len()==replies.len()=>{
                for (reply,accepted) in replies.into_iter().zip(results) {
                    let _=reply.send(if accepted {Reply::Simple("OK".into())} else {Reply::Error("ERR logical disk quota exceeded".into())});
                }
            }
            Ok(Err(e))=>{
                let msg=format!("ERR group commit failed: {e}");
                for r in replies {let _=r.send(Reply::Error(msg.clone()));}
                // No later queued write should run after an ambiguous commit.
                // Ordinary staging errors do not latch uncertainty.
                if store.commit_outcome_uncertain(){return Err("group commit outcome uncertain; restart and verify");}
            }
            _=>{
                // A panic/cancel or incompatible result count is a worker
                // failure, not a normal write rejection. Notify this batch
                // and stop; dropping the receiver closes queued responses.
                for r in replies {let _=r.send(Reply::Error("ERR group commit outcome unavailable; verify before retry".into()));}
                return Err("group commit worker failed or returned invalid result count");
            }
        }
    }
    Ok(())
}
#[cfg(test)]
mod tests{
    use super::*;
    fn request(budget:&Arc<Semaphore>,n:usize)->Request{
        let (reply,_)=oneshot::channel();
        Request{key:vec![],value:Bytes::from(vec![0;n]),reply,enqueued:Instant::now(),
            permit:budget.clone().try_acquire_many_owned(n.max(1) as u32).unwrap()}
    }
    #[tokio::test]
    async fn adaptive_drains_backlog_and_retains_byte_permits(){
        let budget=Arc::new(Semaphore::new(ADMITTED_BYTES));
        let (tx,mut rx)=mpsc::channel(QUEUE);
        let first=request(&budget,MAX_VALUE);
        for _ in 0..8 {tx.try_send(request(&budget,MAX_VALUE)).ok().unwrap();}
        let mut pending=None;
        let batch=collect(first,&mut rx,&mut pending,Collection::Adaptive).await;
        assert_eq!(batch.len(),8);assert!(pending.is_some());
        assert_eq!(budget.available_permits(),ADMITTED_BYTES-9*MAX_VALUE);
        drop(batch);assert_eq!(budget.available_permits(),ADMITTED_BYTES-MAX_VALUE);
        let batch=collect(pending.take().unwrap(),&mut rx,&mut pending,Collection::Adaptive).await;
        assert_eq!(batch.len(),1);drop(batch);
        assert_eq!(budget.available_permits(),ADMITTED_BYTES);
    }
    #[tokio::test]
    async fn full_or_closed_group_queue_releases_byte_reservation()->Result<(),Box<dyn std::error::Error>>{
        use std::time::{SystemTime,UNIX_EPOCH};
        let stamp=SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path=std::env::temp_dir().join(format!("rustcache-group-queue-{}-{stamp}.redb",std::process::id()));
        let result:Result<(),Box<dyn std::error::Error>>=async{
            let store=Arc::new(Store::open(path.to_str().unwrap(),8*1024*1024,0,8*1024*1024,0,false)?);
            let budget=Arc::new(Semaphore::new(ADMITTED_BYTES));
            let (tx,rx)=mpsc::channel(1);
            tx.try_send(request(&budget,1)).ok().unwrap();
            let group=Group{tx,budget:budget.clone(),store};
            let args=||vec![Bytes::from_static(b"SET"),Bytes::from_static(b"k"),Bytes::from(vec![42;MAX_VALUE])];
            let before=budget.available_permits();
            assert!(matches!(group.submit(args()).await,Reply::Error(s) if s.contains("queue full or closed")));
            assert_eq!(budget.available_permits(),before);
            drop(rx);
            assert_eq!(budget.available_permits(),ADMITTED_BYTES);
            assert!(matches!(group.submit(args()).await,Reply::Error(s) if s.contains("queue full or closed")));
            assert_eq!(budget.available_permits(),ADMITTED_BYTES);
            Ok(())
        }.await;
        let _=std::fs::remove_file(path);result
    }
    #[tokio::test]
    async fn fixed_window_uses_original_enqueue_deadline(){
        let budget=Arc::new(Semaphore::new(ADMITTED_BYTES));
        let (_tx,mut rx)=mpsc::channel(QUEUE);
        let mut first=request(&budget,1);
        first.enqueued=Instant::now()-Duration::from_secs(1);
        let mut pending=None;
        let batch=collect(first,&mut rx,&mut pending,Collection::Fixed(Duration::from_millis(10))).await;
        assert_eq!(batch.len(),1);assert!(pending.is_none());
    }
}

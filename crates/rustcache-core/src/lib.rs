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
        // Adaptive collection has no timer. Keep a single blocking worker
        // for the group lifetime rather than schedule a new blocking task
        // for each transaction. All waits still use the bounded mpsc queue.
        // The service closes the final sender and joins this worker at
        // shutdown; the started blocking task must not be aborted.
        let db=store.clone();
        let task=if collection==Collection::Adaptive{
            let runtime=tokio::runtime::Handle::current();
            tokio::task::spawn_blocking(move||runtime.block_on(run(db,rx,collection,true)))
        }else{tokio::spawn(run(db,rx,collection,false))};
        (Self{tx,budget:Arc::new(Semaphore::new(ADMITTED_BYTES)),store},task)
    }
    pub fn eligible(args:&[Bytes])->bool {
        args.len()==3 && args[0].eq_ignore_ascii_case(b"SET") && args[1].len()<=4096 && args[2].len()<=MAX_VALUE
    }
    pub async fn submit(&self,args:Vec<Bytes>)->Reply {
        if !Self::eligible(&args){return Reply::Error("ERR invalid grouped SET".into());}
        // Do not reserve queue space or copy payload once a fatal storage
        // state is observed. A concurrent transition is rechecked at dispatch.
        if let Some(reason)=self.store.storage_failure_reason(){
            return Reply::Error(format!("ERR group SET not admitted: {reason}; restart and verify database"));
        }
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
        // Copying a large value can overlap a fatal transition. Do not
        // publish the reserved request after observing it.
        if let Some(reason)=self.store.storage_failure_reason(){
            return Reply::Error(format!("ERR group SET not admitted: {reason}; restart and verify database"));
        }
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
// Only use this for requests that have never entered group_set. Release
// owned payloads and their byte reservations before notifying clients.
fn reject_unexecuted(request:Request,reason:&str){
    let Request{key,value,reply,permit,..}=request;
    drop(key);drop(value);drop(permit);
    let _=reply.send(Reply::Error(format!("ERR group SET not executed: {reason}; restart and verify database")));
}
fn close_unexecuted(rx:&mut mpsc::Receiver<Request>,pending:&mut Option<Request>,reason:&str){
    // Close before draining to prevent new reservations. Do not wait for a
    // producer that holds an outstanding reservation: a late send will
    // receive the conservative unavailable-outcome fallback on receiver drop.
    rx.close();
    if let Some(request)=pending.take(){reject_unexecuted(request,reason);}
    while let Ok(request)=rx.try_recv(){reject_unexecuted(request,reason);}
}
async fn run<B:Backend+'static>(store:Arc<Store<B>>,mut rx:mpsc::Receiver<Request>,collection:Collection,persistent_blocking:bool)->Result<(),&'static str> {
    let mut pending:Option<Request>=None;
    loop {
        let first=match pending.take(){Some(r)=>r,None=>match rx.recv().await{Some(r)=>r,None=>break}};
        let group=collect(first,&mut rx,&mut pending,collection).await;
        // An admitted request is not yet a transaction. If the store has
        // failed while collecting, this batch is known not to have executed.
        // Classify collected, pending and queued work separately from any
        // previously dispatched transaction.
        if let Some(reason)=store.storage_failure_reason(){
            rx.close();
            for r in group{reject_unexecuted(r,reason);}
            close_unexecuted(&mut rx,&mut pending,reason);
            return Err(reason);
        }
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
        // The persistent path runs only on the blocking thread. Keep
        // the same conservative failure classification and RAII release
        // on panic as the JoinError from a per-batch blocking task.
        let result=if persistent_blocking{
            std::panic::catch_unwind(std::panic::AssertUnwindSafe(move||batch.execute(|writes|db.group_set(writes)))).map_err(|_|())
        }else{
            tokio::task::spawn_blocking(move||batch.execute(|writes|db.group_set(writes))).await.map_err(|_|())
        };
        match result {
            Ok(Ok(results)) if results.len()==replies.len()=>{
                for (reply,accepted) in replies.into_iter().zip(results) {
                    let _=reply.send(if accepted {Reply::Simple("OK".into())} else {Reply::Error("ERR logical disk quota exceeded".into())});
                }
                // Preserve known durable outcomes for this completed batch,
                // but do not dispatch later work after a concurrent fatal latch.
                if let Some(reason)=store.storage_failure_reason(){
                    close_unexecuted(&mut rx,&mut pending,reason);
                    return Err(reason);
                }
            }
            Ok(Err(e))=>{
                let msg=format!("ERR group commit failed: {e}");
                for r in replies {let _=r.send(Reply::Error(msg.clone()));}
                // No later queued write should run after an ambiguous commit.
                // Ordinary staging errors do not latch uncertainty.
                if let Some(reason)=store.storage_failure_reason(){
                    close_unexecuted(&mut rx,&mut pending,reason);
                    return Err(reason);
                }
            }
            _=>{
                // A panic/cancel or incompatible result count is a worker
                // failure, not a normal write rejection. Notify this batch
                // and stop. Only the dispatched batch has unknown outcomes;
                // the remaining pending and queued requests never executed.
                let reason="group commit worker failed or returned invalid result count";
                rx.close();
                for r in replies {let _=r.send(Reply::Error("ERR group commit outcome unavailable; verify before retry".into()));}
                close_unexecuted(&mut rx,&mut pending,reason);
                return Err(reason);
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
    async fn fatal_storage_rejects_new_and_queued_group_writes()->Result<(),Box<dyn std::error::Error>>{
        use std::time::{SystemTime,UNIX_EPOCH};
        let stamp=SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path=std::env::temp_dir().join(format!("rustcache-group-fatal-{}-{stamp}.redb",std::process::id()));
        let result:Result<(),Box<dyn std::error::Error>>=async{
            let open=||Store::open(path.to_str().unwrap(),8*1024*1024,1024*1024,8*1024*1024,0,false);
            let store=Arc::new(open()?);
            store.mset(&[b"anchor".as_slice(),b"old".as_slice()])?;
            let budget=Arc::new(Semaphore::new(ADMITTED_BYTES));
            let (tx,rx)=mpsc::channel(QUEUE);
            let group=Group{tx,budget:budget.clone(),store:store.clone()};
            let mut replies=Vec::new();
            let mut keys=vec![b"anchor".to_vec(),b"new-key".to_vec()];
            keys.extend((0..8).map(|n|format!("queued-{n}").into_bytes()));
            // Ten large writes exceed MAX_BYTES, exercising collected,
            // pending and still queued requests in the fatal path.
            for key in &keys{
                let (reply,response)=oneshot::channel();
                let value=Bytes::from(vec![42;MAX_VALUE]);
                let permit=budget.clone().try_acquire_many_owned((key.len()+value.len()) as u32)?;
                group.tx.try_send(Request{key:key.to_vec(),value,reply,enqueued:Instant::now(),permit}).ok().unwrap();
                replies.push(response);
            }
            let fault=std::panic::catch_unwind(std::panic::AssertUnwindSafe(||{
                let _:Result<(),_>=store.apply(b"fault",|_,_|panic!("injected shard panic before dispatch"));
            }));
            assert!(fault.is_err());
            assert_eq!(store.storage_failure_reason(),Some("storage_shard_failed"));
            let before=budget.available_permits();
            let args=vec![Bytes::from_static(b"SET"),Bytes::from_static(b"late"),Bytes::from_static(b"new")];
            assert!(matches!(group.submit(args).await,Reply::Error(s) if s.contains("not admitted")));
            assert_eq!(budget.available_permits(),before);
            let outcome=tokio::time::timeout(Duration::from_secs(2),run(store.clone(),rx,Collection::Adaptive,false)).await?;
            assert_eq!(outcome,Err("storage_shard_failed"));
            for response in replies{
                assert!(matches!(response.await?,Reply::Error(s) if s.contains("not executed")));
            }
            assert_eq!(budget.available_permits(),ADMITTED_BYTES);
            drop(group);drop(store);
            let reopened=open()?;
            assert_eq!(reopened.inspect(b"anchor",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),b"old");
            for key in keys.iter().skip(1){
                assert!(reopened.inspect(key,|e,_|Ok(e.is_none()))?);
            }
            assert!(reopened.inspect(b"late",|e,_|Ok(e.is_none()))?);
            reopened.mset(&[b"anchor".as_slice(),b"recovered".as_slice()])?;
            Ok(())
        }.await;
        let _=std::fs::remove_file(path);result
    }
    #[tokio::test]
    async fn closing_unexecuted_queue_does_not_wait_for_reserved_sender(){
        let budget=Arc::new(Semaphore::new(ADMITTED_BYTES));
        let (tx,mut rx)=mpsc::channel(QUEUE);
        let slot=tx.try_reserve().unwrap();
        let (reply,response)=oneshot::channel();
        let permit=budget.clone().try_acquire_many_owned(1).unwrap();
        let mut pending=Some(Request{key:vec![],value:Bytes::from_static(b"x"),reply,enqueued:Instant::now(),permit});
        close_unexecuted(&mut rx,&mut pending,"test failure");
        assert!(pending.is_none());
        assert!(tx.is_closed());
        assert_eq!(budget.available_permits(),ADMITTED_BYTES);
        assert!(matches!(response.await.unwrap(),Reply::Error(s) if s.contains("not executed")));
        // An outstanding reserved sender may publish after the drain.
        // Receiver drop closes the response; submit then reports unknown.
        let (reply,response)=oneshot::channel();
        let permit=budget.clone().try_acquire_many_owned(1).unwrap();
        slot.send(Request{key:vec![],value:Bytes::from_static(b"x"),reply,enqueued:Instant::now(),permit});
        drop(rx);
        assert!(response.await.is_err());
        assert_eq!(budget.available_permits(),ADMITTED_BYTES);
    }
    #[tokio::test]
    async fn persistent_adaptive_drains_admitted_writes_on_last_sender()->Result<(),Box<dyn std::error::Error>>{
        use std::time::{SystemTime,UNIX_EPOCH};
        let stamp=SystemTime::now().duration_since(UNIX_EPOCH)?.as_nanos();
        let path=std::env::temp_dir().join(format!("rustcache-group-persistent-{}-{stamp}.redb",std::process::id()));
        let result:Result<(),Box<dyn std::error::Error>>=async{
            let open=||Store::open(path.to_str().unwrap(),8*1024*1024,1024*1024,8*1024*1024,0,false);
            let store=Arc::new(open()?);
            let (group,task)=Group::start(store.clone(),Collection::Adaptive);
            let budget=group.budget.clone();
            let mut responses=Vec::new();
            for n in 0..16u8{
                let (reply,response)=oneshot::channel();
                let key=b"k".to_vec();
                let value=Bytes::from(vec![n;1024]);
                let permit=budget.clone().try_acquire_many_owned((key.len()+value.len()) as u32)?;
                group.tx.send(Request{key,value,reply,permit,enqueued:Instant::now()}).await.ok().unwrap();
                responses.push(response);
            }
            // A disconnected client must not cancel its admitted write.
            drop(responses.pop());
            drop(group);
            assert_eq!(tokio::time::timeout(Duration::from_secs(5),task).await??,Ok(()));
            for response in responses{assert!(matches!(response.await?,Reply::Simple(s) if s=="OK"));}
            assert_eq!(budget.available_permits(),ADMITTED_BYTES);
            drop(store);
            let reopened=open()?;
            assert_eq!(reopened.inspect(b"k",|e,_|Ok(e.unwrap().value.clone()))?.as_ref(),&[15u8;1024]);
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

//! Fixed-memory approximate LFU sketch. No per-key allocations or disk writes.
use std::{sync::atomic::{AtomicU8,AtomicU64,Ordering},time::{Instant,Duration}};
const WIDTH:usize=4096;
const DEPTH:usize=4;
const AGE:Duration=Duration::from_secs(60);
pub struct Frequency {
    counters:Box<[AtomicU8]>,
    start:Instant,
    last_age:AtomicU64,
}
impl Frequency {
    pub fn new()->Self {
        Self{counters:(0..WIDTH*DEPTH).map(|_|AtomicU8::new(0)).collect::<Vec<_>>().into_boxed_slice(),
             start:Instant::now(),last_age:AtomicU64::new(0)}
    }
    fn index(hash:u64,row:usize)->usize {
        let mut h=hash.wrapping_add((row as u64+1).wrapping_mul(0x9e3779b97f4a7c15));
        h=(h^(h>>30)).wrapping_mul(0xbf58476d1ce4e5b9);
        h=(h^(h>>27)).wrapping_mul(0x94d049bb133111eb);
        row*WIDTH+((h^(h>>31)) as usize & (WIDTH-1))
    }
    pub fn record(&self,hash:u64) {
        for row in 0..DEPTH {
            let c=&self.counters[Self::index(hash,row)];
            // Saturated hot counters need no read-modify-write. CAS retries
            // still preserve increments racing with other records or aging.
            let mut previous=c.load(Ordering::Relaxed);
            while previous<u8::MAX{
                match c.compare_exchange_weak(previous,previous+1,Ordering::Relaxed,Ordering::Relaxed){
                    Ok(_)=>break,
                    Err(actual)=>previous=actual,
                }
            }
        }
    }
    pub fn estimate(&self,hash:u64)->u8 {
        (0..DEPTH).map(|row|self.counters[Self::index(hash,row)].load(Ordering::Relaxed)).min().unwrap_or(0)
    }
    pub fn tracking_bytes(&self)->usize {self.counters.len()*std::mem::size_of::<AtomicU8>()}
    fn age(&self,periods:u64) {
        // Eight halvings clear an 8-bit counter; apply missed intervals in
        // one bounded pass, without rewriting already-empty counters.
        let shift=periods.min(8) as u32;
        for c in self.counters.iter() {
            let mut previous=c.load(Ordering::Relaxed);
            loop{
                let next=previous.checked_shr(shift).unwrap_or(0);
                if next==previous{break;}
                match c.compare_exchange_weak(previous,next,Ordering::Relaxed,Ordering::Relaxed){
                    Ok(_)=>break,
                    Err(actual)=>previous=actual,
                }
            }
        }
    }
    fn age_at(&self,now:u64){
        let last=self.last_age.load(Ordering::Relaxed);
        let periods=now.saturating_sub(last)/AGE.as_secs();
        if periods==0{return;}
        // Preserve the remainder of the current interval. A CAS winner
        // owns these intervals; concurrent callers cannot age them twice.
        let boundary=last+periods*AGE.as_secs();
        if self.last_age.compare_exchange(last,boundary,Ordering::Relaxed,Ordering::Relaxed).is_ok(){
            self.age(periods);
        }
    }
    pub fn age_if_due(&self) {
        self.age_at(self.start.elapsed().as_secs());
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn aging_catches_up_and_preserves_interval_boundary(){
        let f=Frequency::new();
        for _ in 0..255{f.record(42);}
        f.age_at(59);assert_eq!(f.estimate(42),255);
        f.age_at(179);assert_eq!(f.estimate(42),63);
        f.age_at(179);assert_eq!(f.estimate(42),63);
        f.age_at(180);assert_eq!(f.estimate(42),31);
        f.age_at(660);assert_eq!(f.estimate(42),0);
        f.record(42);assert_eq!(f.estimate(42),1);
        f.age_at(659);assert_eq!(f.estimate(42),1);
    }
    #[test]
    fn concurrent_records_saturate_and_one_aging_interval_is_claimed(){
        let f=Frequency::new();
        std::thread::scope(|scope|{
            for _ in 0..4{
                let shared=&f;
                scope.spawn(move||{for _ in 0..40{shared.record(42);}});
            }
        });
        assert_eq!(f.estimate(42),160);
        std::thread::scope(|scope|{
            for _ in 0..4{
                let shared=&f;
                scope.spawn(move||shared.age_at(60));
            }
        });
        assert_eq!(f.estimate(42),80);
        std::thread::scope(|scope|{
            for _ in 0..4{
                let shared=&f;
                scope.spawn(move||{for _ in 0..100{shared.record(42);}});
            }
        });
        assert_eq!(f.estimate(42),255);
    }
    #[test]
    fn fixed_memory_saturation_and_aging() {
        let f=Frequency::new();
        for _ in 0..300 {f.record(1);}
        assert_eq!(f.estimate(1),255);
        assert_eq!(f.tracking_bytes(),16384);
        f.age(1);assert_eq!(f.estimate(1),127);
        f.record(1);assert_eq!(f.estimate(1),128);
    }
}

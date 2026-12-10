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
            let _=c.fetch_update(Ordering::Relaxed,Ordering::Relaxed,|v|Some(v.saturating_add(1)));
        }
    }
    pub fn estimate(&self,hash:u64)->u8 {
        (0..DEPTH).map(|row|self.counters[Self::index(hash,row)].load(Ordering::Relaxed)).min().unwrap_or(0)
    }
    pub fn tracking_bytes(&self)->usize {self.counters.len()*std::mem::size_of::<AtomicU8>()}
    fn age(&self) {
        for c in self.counters.iter() {
            let _=c.fetch_update(Ordering::Relaxed,Ordering::Relaxed,|v|Some(v/2));
        }
    }
    pub fn age_if_due(&self) {
        let now=self.start.elapsed().as_secs();
        let last=self.last_age.load(Ordering::Relaxed);
        if now.saturating_sub(last)>=AGE.as_secs() &&
           self.last_age.compare_exchange(last,now,Ordering::Relaxed,Ordering::Relaxed).is_ok() {
            self.age();
        }
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn fixed_memory_saturation_and_aging() {
        let f=Frequency::new();
        for _ in 0..300 {f.record(1);}
        assert_eq!(f.estimate(1),255);
        assert_eq!(f.tracking_bytes(),16384);
        f.age();assert_eq!(f.estimate(1),127);
        f.record(1);assert_eq!(f.estimate(1),128);
    }
}

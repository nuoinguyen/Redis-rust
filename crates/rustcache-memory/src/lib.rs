mod frequency;
mod pressure;
pub use frequency::Frequency;
pub use pressure::Pressure;
use std::sync::Arc;
use rustcache_storage::Entry;
pub type HotCache=moka::sync::Cache<Vec<u8>,Arc<Entry>>;
pub fn hot_cache(capacity:u64)->Option<HotCache>{
(capacity > 0).then(|| moka::sync::Cache::builder().max_capacity(capacity)
            .weigher(|k: &Vec<u8>, v: &Arc<Entry>| (k.len().saturating_add(v.value.len()).saturating_add(128)).min(u32::MAX as usize) as u32).build())
}

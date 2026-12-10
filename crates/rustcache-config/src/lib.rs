use anyhow::{bail,Context,Result};
use std::{env,path::PathBuf,sync::Arc,time::Duration};
// Admission reservation, not an RSS guarantee: includes frame, decoded payload and reply.
const CONNECTION_RESERVATION_MB: usize = 32;
const GROUP_RESERVATION_MB:usize=8;
const BASELINE_RESERVATION_MB:usize=64;
/// Planning estimate, not an allocator/RSS bound. Active slots are dynamic;
/// page/L1 capacity and idle connection overhead are static reservations.
fn memory_plan(max_conn:usize,page:usize,hot:u64,group_enabled:bool,active_mb:usize,total_mb:usize)->Result<(usize,usize)> {
    let maximum=max_conn.checked_mul(CONNECTION_RESERVATION_MB).context("connection reservation overflow")?;
    let fixed=BASELINE_RESERVATION_MB.checked_add(max_conn).and_then(|n|n.checked_add(page))
        .and_then(|n|n.checked_add(usize::try_from(hot).ok()?))
        .and_then(|n|n.checked_add(if group_enabled{GROUP_RESERVATION_MB}else{0}))
        .context("fixed memory reservation overflow")?;
    let active=if active_mb==0 {
        if total_mb==0{maximum}
        else{maximum.min(total_mb.saturating_sub(fixed)/CONNECTION_RESERVATION_MB*CONNECTION_RESERVATION_MB)}
    }else{active_mb};
    if active<CONNECTION_RESERVATION_MB || active>maximum || active%CONNECTION_RESERVATION_MB!=0 {
        bail!("active request budget must fit 1..=max_connections slots of 32 MiB");
    }
    let planned=fixed.checked_add(active).context("memory plan overflow")?;
    if total_mb!=0 && planned>total_mb{bail!("configured memory envelope exceeds total memory budget");}
    Ok((active/CONNECTION_RESERVATION_MB,planned))
}

pub struct Settings {pub addr:std::net::SocketAddr,pub path:String,pub page:usize,pub hot:u64,pub mode:String,pub quota_mb:u64,pub physical_mb:u64,pub disk_reserve_bytes:u64,pub eviction:bool,pub lfu:bool,pub metrics_addr:Option<std::net::SocketAddr>,pub cleanup_ms:u64,pub cleanup_batch:usize,pub max_conn:usize,pub max_work:usize,pub password:Option<Arc<Vec<u8>>>,pub frame_timeout:Duration,pub response_timeout:Duration,pub source:Option<PathBuf>,pub high:u64,pub low:u64,pub group_us:u64,pub group_adaptive:bool,pub active_slots:usize,pub planned_memory_mb:usize,pub memory_budget_mb:usize}
pub struct Loader { values:toml::Table }
impl Loader {
 pub fn load()->Result<Self>{
 let values=match env::var_os("RUSTCACHE_CONFIG") {Some(path)=>std::fs::read_to_string(path)?.parse::<toml::Table>()?,None=>toml::Table::new()};
 const ALLOWED:&[&str]=&["ADDR","DB","PAGE_CACHE_MB","HOT_CACHE_MB","MODE","LOGICAL_QUOTA_MB","PHYSICAL_HIGH_WATER_MB","DISK_RESERVE_MB","DISK_EVICTION","METRICS_ADDR","CLEANUP_MS","CLEANUP_BATCH","MAX_CONNECTIONS","MAX_WORK","CONNECTION_BUDGET_MB","FRAME_TIMEOUT_MS","RESPONSE_TIMEOUT_MS","MEMORY_HIGH_MB","MEMORY_LOW_MB","MEMORY_SAMPLE_FILE","GROUP_COMMIT_US","GROUP_COMMIT_MODE","ACTIVE_REQUEST_BUDGET_MB","MEMORY_BUDGET_MB"];
 for (key,value) in &values {if !key.strip_prefix("RUSTCACHE_").is_some_and(|k|ALLOWED.contains(&k)) || !matches!(value,toml::Value::String(_)|toml::Value::Integer(_)){bail!("invalid configuration key or value: {key}");}}
 Ok(Self{values}) }
 fn value(&self,name:&str)->std::result::Result<String,env::VarError>{
 match env::var(name) {Ok(v)=>Ok(v),Err(env::VarError::NotPresent)=>match self.values.get(name){Some(toml::Value::String(v))=>Ok(v.clone()),Some(toml::Value::Integer(v))=>Ok(v.to_string()),_=>Err(env::VarError::NotPresent)},Err(e)=>Err(e)}}
 fn setting<T:std::str::FromStr>(&self,name:&str,fallback:&str)->Result<T>{self.value(name).unwrap_or_else(|_|fallback.to_owned()).parse().map_err(|_|anyhow::anyhow!("invalid {name}"))}
 pub fn path(&self)->String{self.value("RUSTCACHE_DB").unwrap_or_else(|_|"rustcache.redb".into())}
 pub fn settings(&self)->Result<Settings>{
 let addr:std::net::SocketAddr=self.setting("RUSTCACHE_ADDR","127.0.0.1:6380")?;
 let path=self.path();
    let page:usize=self.setting("RUSTCACHE_PAGE_CACHE_MB","64")?;
    let hot:u64=self.setting("RUSTCACHE_HOT_CACHE_MB","128")?;
    let mode=self.value("RUSTCACHE_MODE").unwrap_or_else(|_| "hybrid".into());
    let quota_mb:u64=self.setting("RUSTCACHE_LOGICAL_QUOTA_MB","102400")?;
    let physical_mb:u64=self.setting("RUSTCACHE_PHYSICAL_HIGH_WATER_MB","0")?;
    if physical_mb>u64::MAX/(1024*1024) {bail!("invalid physical high-water mark");}
    let disk_reserve_mb:u64=self.setting("RUSTCACHE_DISK_RESERVE_MB","0")?;
    let disk_reserve_bytes=disk_reserve_mb.checked_mul(1024*1024).context("invalid disk reserve")?;
    let (eviction,lfu)=match self.value("RUSTCACHE_DISK_EVICTION").unwrap_or_else(|_| "noeviction".into()).as_str() {
        "noeviction"=>(false,false), "allkeys-storage-order"=>(true,false),
        "allkeys-lfu-approx"=>(true,true), _=>bail!("invalid disk eviction policy")
    };
    let metrics_addr=self.value("RUSTCACHE_METRICS_ADDR").ok().filter(|s|!s.is_empty())
        .map(|s| s.parse::<std::net::SocketAddr>()).transpose()?;
    if metrics_addr.is_some_and(|a|!a.ip().is_loopback()) {bail!("metrics address must be loopback");}
    let cleanup_ms:u64=self.setting("RUSTCACHE_CLEANUP_MS","1000")?;
    let cleanup_batch:usize=self.setting("RUSTCACHE_CLEANUP_BATCH","256")?;
    if quota_mb==0 || quota_mb>u64::MAX/(1024*1024) || !(10..=60000).contains(&cleanup_ms) || !(1..=4096).contains(&cleanup_batch) {bail!("invalid storage limits");}
    let max_conn:usize=self.setting("RUSTCACHE_MAX_CONNECTIONS","128")?;
    let max_work:usize=self.setting("RUSTCACHE_MAX_WORK","32")?;
    let connection_budget:usize=self.setting("RUSTCACHE_CONNECTION_BUDGET_MB","4096")?;
    if connection_budget < CONNECTION_RESERVATION_MB || max_conn > connection_budget / CONNECTION_RESERVATION_MB {
        bail!("max connections exceed connection admission budget");
    }
    if !(1..=4096).contains(&max_conn) || !(1..=256).contains(&max_work) || !(1..=16384).contains(&page) || hot>16384 {bail!("invalid resource limits");}
    let hot=match mode.as_str(){"disk"=>0,"hybrid"=>hot,_=>bail!("mode must be disk or hybrid")};
    let password=env::var("RUSTCACHE_PASSWORD").ok().filter(|s| !s.is_empty()).map(|s| Arc::new(s.into_bytes()));
    if password.as_ref().is_some_and(|p| p.len()>4096) {bail!("password too long");}
    if !addr.ip().is_loopback() && password.is_none() {bail!("password required for non-loopback bind");}
    let frame_ms:u64=self.setting("RUSTCACHE_FRAME_TIMEOUT_MS","30000")?;
    if !(100..=120000).contains(&frame_ms) {bail!("invalid frame timeout");}
    let frame_timeout=Duration::from_millis(frame_ms);
    let response_ms:u64=self.setting("RUSTCACHE_RESPONSE_TIMEOUT_MS","30000")?;
    if !(100..=120000).contains(&response_ms){bail!("invalid response timeout");}
    let response_timeout=Duration::from_millis(response_ms);
    let high_mb:u64=self.setting("RUSTCACHE_MEMORY_HIGH_MB","0")?;
    let low_mb:u64=self.setting("RUSTCACHE_MEMORY_LOW_MB","0")?;
    let source=self.value("RUSTCACHE_MEMORY_SAMPLE_FILE").ok().filter(|p|!p.is_empty()).map(PathBuf::from);
    let high=high_mb.checked_mul(1024*1024).context("invalid memory high threshold")?;
    let low=low_mb.checked_mul(1024*1024).context("invalid memory low threshold")?;
    let group_us:u64=self.setting("RUSTCACHE_GROUP_COMMIT_US","0")?;
    let group_adaptive=match self.value("RUSTCACHE_GROUP_COMMIT_MODE").unwrap_or_else(|_|"fixed".into()).as_str(){
        "fixed"=>false,"adaptive"=>true,_=>bail!("invalid group commit mode")
    };
    if group_us>10000 || (group_us>0 && (eviction || physical_mb!=0)) {bail!("group commit requires 1–10000 us, noeviction and disabled physical high-water");}

    let active_mb:usize=self.setting("RUSTCACHE_ACTIVE_REQUEST_BUDGET_MB","0")?;
    let memory_budget_mb:usize=self.setting("RUSTCACHE_MEMORY_BUDGET_MB","0")?;
    let (active_slots,planned_memory_mb)=memory_plan(max_conn,page,hot,group_us>0,active_mb,memory_budget_mb)?;
 Ok(Settings{addr,path,page,hot,mode,quota_mb,physical_mb,disk_reserve_bytes,eviction,lfu,metrics_addr,cleanup_ms,cleanup_batch,max_conn,max_work,password,frame_timeout,response_timeout,source,high,low,group_us,group_adaptive,active_slots,planned_memory_mb,memory_budget_mb})
 }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn memory_plan_preserves_defaults_and_bounds(){
        assert_eq!(memory_plan(8,8,8,false,0,0).unwrap(),(8,344));
        assert_eq!(memory_plan(8,8,8,true,0,160).unwrap(),(2,160));
        assert!(memory_plan(8,8,8,true,96,160).is_err());
        assert!(memory_plan(8,8,8,false,31,0).is_err());
        assert!(memory_plan(8,8,8,false,288,0).is_err());
        assert!(memory_plan(8,8,8,false,0,100).is_err());
        assert_eq!(memory_plan(8,8,8,false,32,120).unwrap(),(1,120));
    }
}

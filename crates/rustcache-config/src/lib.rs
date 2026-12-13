use anyhow::{bail,Context,Result};
use std::{env,io::Read,path::PathBuf,sync::Arc,time::Duration};
// Nonblocking open prevents a replacement FIFO from hanging startup
// between the pathname preflight and descriptor validation on Unix.
fn open_regular_file(path:&std::path::Path,kind:&str)->Result<std::fs::File>{
    let mut options=std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file=options.open(path).map_err(|_|anyhow::anyhow!("cannot open {kind} file"))?;
    if !file.metadata().map_err(|_|anyhow::anyhow!("cannot inspect {kind} file"))?.is_file(){bail!("{kind} file must be regular");}
    Ok(file)
}
fn open_password_file(path:&std::path::Path)->Result<std::fs::File>{
    open_regular_file(path,"password")
}
const MAX_CONFIG_BYTES:usize=1024*1024;
fn read_config_file(path:&std::path::Path)->Result<toml::Table>{
    // Like the secret loader, reject special files before opening and
    // recheck the opened descriptor. A FIFO must not hang service startup.
    if !std::fs::metadata(path).context("cannot inspect configuration file")?.is_file(){
        bail!("configuration file must be regular");
    }
    let file=open_regular_file(path,"configuration")?;
    // Limit bytes actually read, including when the file grows after open.
    // Parser errors must not echo configuration contents.
    let mut raw=Vec::new();
    file.take(MAX_CONFIG_BYTES as u64+1).read_to_end(&mut raw)
        .map_err(|_|anyhow::anyhow!("cannot read configuration file"))?;
    if raw.len()>MAX_CONFIG_BYTES{bail!("configuration file exceeds 1 MiB");}
    let text=std::str::from_utf8(&raw).map_err(|_|anyhow::anyhow!("invalid configuration encoding"))?;
    text.parse::<toml::Table>().map_err(|_|anyhow::anyhow!("invalid configuration TOML"))
}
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

pub struct Settings {pub addr:std::net::SocketAddr,pub path:String,pub page:usize,pub hot:u64,pub cache_entry_limit:u64,pub cache_write_allocate:bool,pub mode:String,pub quota_mb:u64,pub physical_mb:u64,pub disk_reserve_bytes:u64,pub eviction:bool,pub lfu:bool,pub metrics_addr:Option<std::net::SocketAddr>,pub cleanup_ms:u64,pub cleanup_batch:usize,pub max_conn:usize,pub max_work:usize,pub password:Option<Arc<Vec<u8>>>,pub frame_timeout:Duration,pub response_timeout:Duration,pub source:Option<PathBuf>,pub high:u64,pub low:u64,pub group_us:u64,pub group_adaptive:bool,pub active_slots:usize,pub planned_memory_mb:usize,pub memory_budget_mb:usize,pub auth_max_failures:u32}
pub struct Loader { values:toml::Table }
impl Loader {
 pub fn load()->Result<Self>{
 let values=match env::var_os("RUSTCACHE_CONFIG") {Some(path)=>read_config_file(std::path::Path::new(&path))?,None=>toml::Table::new()};
 const ALLOWED:&[&str]=&["ADDR","DB","STORAGE_FORMAT","V2_CHUNK_KB","PAGE_CACHE_MB","HOT_CACHE_MB","L1_MAX_ENTRY_KB","L1_WRITE_POLICY","MODE","LOGICAL_QUOTA_MB","PHYSICAL_HIGH_WATER_MB","DISK_RESERVE_MB","DISK_EVICTION","METRICS_ADDR","CLEANUP_MS","CLEANUP_BATCH","MAX_CONNECTIONS","MAX_WORK","CONNECTION_BUDGET_MB","FRAME_TIMEOUT_MS","RESPONSE_TIMEOUT_MS","MEMORY_HIGH_MB","MEMORY_LOW_MB","MEMORY_SAMPLE_FILE","GROUP_COMMIT_US","GROUP_COMMIT_MODE","ACTIVE_REQUEST_BUDGET_MB","MEMORY_BUDGET_MB","AUTH_MAX_FAILURES"];
 for (key,value) in &values {if !key.strip_prefix("RUSTCACHE_").is_some_and(|k|ALLOWED.contains(&k)) || !matches!(value,toml::Value::String(_)|toml::Value::Integer(_)){bail!("invalid configuration key or value");}}
 Ok(Self{values}) }
 fn value(&self,name:&str)->Result<Option<String>>{
    match env::var(name){
        Ok(v)=>Ok(Some(v)),
        Err(env::VarError::NotPresent)=>Ok(match self.values.get(name){
            Some(toml::Value::String(v))=>Some(v.clone()),
            Some(toml::Value::Integer(v))=>Some(v.to_string()),
            _=>None
        }),
        // Never print the invalid value: configuration can contain secrets.
        Err(env::VarError::NotUnicode(_))=>bail!("invalid UTF-8 in {name}")
    }
 }
 fn setting<T:std::str::FromStr>(&self,name:&str,fallback:&str)->Result<T>{
    self.value(name)?.unwrap_or_else(||fallback.to_owned()).parse().map_err(|_|anyhow::anyhow!("invalid {name}"))
 }
 pub fn storage_format(&self)->Result<String>{
    let format=self.value("RUSTCACHE_STORAGE_FORMAT")?.unwrap_or_else(||"v1".into());
    if !matches!(format.as_str(),"v1"|"v2"){bail!("storage format must be v1 or v2");}
    Ok(format)
 }
 /// Creation/migration only. Existing V2 files retain their persisted layout.
 pub fn v2_chunk_bytes(&self)->Result<usize>{
    let kb:usize=self.setting("RUSTCACHE_V2_CHUNK_KB","60")?;
    if !matches!(kb,60|120|240){bail!("V2 chunk size must be 60, 120 or 240 KiB");}
    Ok(kb*1024)
 }
 pub fn logical_quota_bytes(&self)->Result<u64>{
    let mb:u64=self.setting("RUSTCACHE_LOGICAL_QUOTA_MB","102400")?;
    if mb==0{bail!("invalid logical quota");}
    mb.checked_mul(1024*1024).context("invalid logical quota")
 }
 pub fn path(&self)->Result<String>{
    let path=self.value("RUSTCACHE_DB")?.unwrap_or_else(||"rustcache.redb".into());
    if path.is_empty(){bail!("empty RUSTCACHE_DB");}
    Ok(path)
 }
 fn password(&self)->Result<Option<Arc<Vec<u8>>>>{
    let direct=env::var_os("RUSTCACHE_PASSWORD");
    let file=env::var_os("RUSTCACHE_PASSWORD_FILE");
    if direct.is_some()&&file.is_some(){bail!("configure only one of RUSTCACHE_PASSWORD or RUSTCACHE_PASSWORD_FILE");}
    let secret=if let Some(path)=file{
        // Reject special files before open (a FIFO may block at open).
        // Configuration paths must remain trusted and not be swapped concurrently.
        if !std::fs::metadata(&path).map_err(|_|anyhow::anyhow!("cannot open password file"))?.is_file(){bail!("password file must be regular");}
        let file=open_password_file(std::path::Path::new(&path))?;
        let mut raw=Vec::new();
        file.take(4099).read_to_end(&mut raw).map_err(|_|anyhow::anyhow!("cannot read password file"))?;
        // Permit one conventional final LF or CRLF, not arbitrary whitespace.
        if raw.last()==Some(&b'\n'){raw.pop();if raw.last()==Some(&b'\r'){raw.pop();}}
        if raw.is_empty()||raw.len()>4096{bail!("invalid password file length");}
        Some(raw)
    }else if let Some(value)=direct{
        let value=value.into_string().map_err(|_|anyhow::anyhow!("invalid UTF-8 in RUSTCACHE_PASSWORD"))?;
        if value.is_empty(){None}else{Some(value.into_bytes())}
    }else{None};
    if secret.as_ref().is_some_and(|p|p.len()>4096){bail!("password too long");}
    Ok(secret.map(Arc::new))
 }
 /// Offline operations do not require unrelated network settings.
 pub fn page_cache_mb(&self)->Result<usize>{
    let page:usize=self.setting("RUSTCACHE_PAGE_CACHE_MB","64")?;
    if !(1..=16384).contains(&page){bail!("invalid page cache size");}
    Ok(page)
 }
 pub fn settings(&self)->Result<Settings>{
 let addr:std::net::SocketAddr=self.setting("RUSTCACHE_ADDR","127.0.0.1:6380")?;
 let path=self.path()?;
    let page=self.page_cache_mb()?;
    let hot:u64=self.setting("RUSTCACHE_HOT_CACHE_MB","128")?;
    let mode=self.value("RUSTCACHE_MODE")?.unwrap_or_else(|| "hybrid".into());
    let quota_mb:u64=self.setting("RUSTCACHE_LOGICAL_QUOTA_MB","102400")?;
    let physical_mb:u64=self.setting("RUSTCACHE_PHYSICAL_HIGH_WATER_MB","0")?;
    if physical_mb>u64::MAX/(1024*1024) {bail!("invalid physical high-water mark");}
    let disk_reserve_mb:u64=self.setting("RUSTCACHE_DISK_RESERVE_MB","0")?;
    let disk_reserve_bytes=disk_reserve_mb.checked_mul(1024*1024).context("invalid disk reserve")?;
    let (eviction,lfu)=match self.value("RUSTCACHE_DISK_EVICTION")?.unwrap_or_else(|| "noeviction".into()).as_str() {
        "noeviction"=>(false,false), "allkeys-storage-order"=>(true,false),
        "allkeys-lfu-approx"=>(true,true), _=>bail!("invalid disk eviction policy")
    };
    let metrics_addr=self.value("RUSTCACHE_METRICS_ADDR")?.filter(|s|!s.is_empty())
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
    let cache_entry_limit=self.setting::<u64>("RUSTCACHE_L1_MAX_ENTRY_KB","0")?.checked_mul(1024).context("invalid L1 entry limit")?;
    let cache_write_allocate=match self.value("RUSTCACHE_L1_WRITE_POLICY")?.unwrap_or_else(||"write-allocate".into()).as_str(){
        "write-allocate"=>true,"read-fill"=>false,_=>bail!("invalid L1 write policy")
    };
    let password=self.password()?;
    let auth_max_failures:u32=self.setting("RUSTCACHE_AUTH_MAX_FAILURES","5")?;
    if auth_max_failures>100 {bail!("invalid authentication failure limit");}
    if !addr.ip().is_loopback() && password.is_none() {bail!("password required for non-loopback bind");}
    let frame_ms:u64=self.setting("RUSTCACHE_FRAME_TIMEOUT_MS","30000")?;
    if !(100..=120000).contains(&frame_ms) {bail!("invalid frame timeout");}
    let frame_timeout=Duration::from_millis(frame_ms);
    let response_ms:u64=self.setting("RUSTCACHE_RESPONSE_TIMEOUT_MS","30000")?;
    if !(100..=120000).contains(&response_ms){bail!("invalid response timeout");}
    let response_timeout=Duration::from_millis(response_ms);
    let high_mb:u64=self.setting("RUSTCACHE_MEMORY_HIGH_MB","0")?;
    let low_mb:u64=self.setting("RUSTCACHE_MEMORY_LOW_MB","0")?;
    let source=self.value("RUSTCACHE_MEMORY_SAMPLE_FILE")?.filter(|p|!p.is_empty()).map(PathBuf::from);
    let high=high_mb.checked_mul(1024*1024).context("invalid memory high threshold")?;
    let low=low_mb.checked_mul(1024*1024).context("invalid memory low threshold")?;
    if source.is_some() && !(low<high && high>0){bail!("pressure requires 0 <= low < high");}
    if source.is_none() && (high!=0||low!=0){bail!("pressure thresholds require a sample source");}
    let group_us:u64=self.setting("RUSTCACHE_GROUP_COMMIT_US","0")?;
    let group_adaptive=match self.value("RUSTCACHE_GROUP_COMMIT_MODE")?.unwrap_or_else(||"fixed".into()).as_str(){
        "fixed"=>false,"adaptive"=>true,_=>bail!("invalid group commit mode")
    };
    if group_us>10000 || (group_us>0 && (eviction || physical_mb!=0)) {bail!("group commit requires 1–10000 us, noeviction and disabled physical high-water");}

    let active_mb:usize=self.setting("RUSTCACHE_ACTIVE_REQUEST_BUDGET_MB","0")?;
    let memory_budget_mb:usize=self.setting("RUSTCACHE_MEMORY_BUDGET_MB","0")?;
    let (active_slots,planned_memory_mb)=memory_plan(max_conn,page,hot,group_us>0,active_mb,memory_budget_mb)?;
 Ok(Settings{addr,path,page,hot,cache_entry_limit,cache_write_allocate,mode,quota_mb,physical_mb,disk_reserve_bytes,eviction,lfu,metrics_addr,cleanup_ms,cleanup_batch,max_conn,max_work,password,frame_timeout,response_timeout,source,high,low,group_us,group_adaptive,active_slots,planned_memory_mb,memory_budget_mb,auth_max_failures})
 }
}

#[cfg(test)]
mod tests{
    use super::*;
    #[cfg(unix)]
    #[test]
    fn password_open_rejects_fifo_without_writer()->Result<()>{
        use std::os::unix::ffi::OsStrExt;
        let path=std::env::temp_dir().join(format!("rustcache-fifo-password_open_rejects_fifo_without_writer-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos()));
        let raw=std::ffi::CString::new(path.as_os_str().as_bytes())?;
        if unsafe{libc::mkfifo(raw.as_ptr(),0o600)}!=0{return Err(std::io::Error::last_os_error().into());}
        // Directly exercise the post-preflight open path. No FIFO writer
        // exists; a blocking open would never complete.
        let (tx,rx)=std::sync::mpsc::channel();
        let target=path.clone();
        let thread=std::thread::spawn(move||{let _=tx.send(open_password_file(&target).is_err());});
        let result=rx.recv_timeout(Duration::from_secs(2));
        let _=std::fs::remove_file(&path);
        assert!(result?);
        thread.join().expect("open worker panicked");
        Ok(())
    }
    #[cfg(unix)]
    #[test]
    fn configuration_loader_rejects_special_files_and_reads_regular_toml()->Result<()>{
        use std::os::unix::ffi::OsStrExt;
        let path=std::env::temp_dir().join(format!("rustcache-config-file-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos()));
        let raw=std::ffi::CString::new(path.as_os_str().as_bytes())?;
        if unsafe{libc::mkfifo(raw.as_ptr(),0o600)}!=0{return Err(std::io::Error::last_os_error().into());}
        let (tx,rx)=std::sync::mpsc::channel();
        let target=path.clone();
        let thread=std::thread::spawn(move||{let _=tx.send(read_config_file(&target).is_err());});
        let result=rx.recv_timeout(Duration::from_secs(2));
        std::fs::remove_file(&path)?;
        assert!(result?);
        thread.join().expect("configuration worker panicked");
        let result=(||->Result<()>{
            std::fs::write(&path,"RUSTCACHE_PAGE_CACHE_MB = 32\n")?;
            let values=read_config_file(&path)?;
            assert_eq!(values["RUSTCACHE_PAGE_CACHE_MB"].as_integer(),Some(32));
            std::fs::write(&path,"invalid = [")?;
            assert!(read_config_file(&path).is_err());
            Ok(())
        })();
        let _=std::fs::remove_file(path);
        result
    }
    #[test]
    fn configuration_read_is_bounded_and_errors_do_not_echo_contents()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-config-bounded-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos()));
        let result=(||->Result<()>{
            let mut valid=b"RUSTCACHE_PAGE_CACHE_MB = 32\n#".to_vec();
            valid.resize(MAX_CONFIG_BYTES,b'x');
            std::fs::write(&path,&valid)?;
            assert_eq!(read_config_file(&path)?["RUSTCACHE_PAGE_CACHE_MB"].as_integer(),Some(32));
            valid.push(b'x');
            std::fs::write(&path,&valid)?;
            assert_eq!(read_config_file(&path).unwrap_err().to_string(),"configuration file exceeds 1 MiB");
            std::fs::write(&path,b"RUSTCACHE_DB = \"private-marker-73")?;
            let error=read_config_file(&path).unwrap_err();
            assert_eq!(error.to_string(),"invalid configuration TOML");
            assert!(!format!("{error:?}").contains("private-marker-73"));
            std::fs::write(&path,[0xff,0xfe])?;
            assert_eq!(read_config_file(&path).unwrap_err().to_string(),"invalid configuration encoding");
            Ok(())
        })();
        let _=std::fs::remove_file(path);
        result
    }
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

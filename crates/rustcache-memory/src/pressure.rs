//! Optional memory admission guard. No claim of a hard process memory bound.
use anyhow::{bail,Context,Result};
use std::{io::Read,path::PathBuf,sync::atomic::{AtomicBool,AtomicU64,Ordering}};

// Keep the descriptor open nonblocking on Unix: a trusted sample path
// may be replaced with a FIFO between metadata() and open(). Recheck the
// opened descriptor before reading. Regular files (including cgroupfs)
// are unaffected by O_NONBLOCK.
fn open_sample(path:&std::path::Path)->Result<std::fs::File>{
    let mut options=std::fs::OpenOptions::new();
    options.read(true);
    #[cfg(unix)]
    {
        use std::os::unix::fs::OpenOptionsExt;
        options.custom_flags(libc::O_NONBLOCK);
    }
    let file=options.open(path)?;
    if !file.metadata()?.is_file(){bail!("pressure sample must be a regular file");}
    Ok(file)
}

pub struct Pressure {
    source: Option<PathBuf>,
    high: u64,
    low: u64,
    current: AtomicU64,
    blocked: AtomicBool,
    valid: AtomicBool,
    rejected: AtomicU64,
    sample_errors: AtomicU64,
}
impl Default for Pressure {
    fn default()->Self {Self::new(None,0,0).expect("disabled pressure config")}
}
impl Pressure {
    pub fn new(source:Option<PathBuf>,high:u64,low:u64)->Result<Self> {
        if source.is_some() && !(low<high && high>0) {bail!("pressure requires 0 <= low < high");}
        if source.is_none() && (high!=0 || low!=0) {bail!("pressure thresholds require a sample source");}
        Ok(Self{source,high,low,current:AtomicU64::new(0),blocked:AtomicBool::new(false),
            valid:AtomicBool::new(false),rejected:AtomicU64::new(0),sample_errors:AtomicU64::new(0)})
    }
    pub fn enabled(&self)->bool {self.source.is_some()}
    fn update(&self,value:u64) {
        self.current.store(value,Ordering::Relaxed);
        // Single sampling task owns transitions; readers only observe state.
        let was=self.blocked.load(Ordering::Relaxed);
        self.blocked.store(if was {value>self.low} else {value>=self.high},Ordering::Release);
        self.valid.store(true,Ordering::Release);
    }
    pub fn sample(&self)->Result<()> {
        let Some(path)=&self.source else {return Ok(());};
        let result=(||->Result<u64>{
            if !std::fs::metadata(path)?.is_file(){bail!("pressure sample must be a regular file");}
            let mut file=open_sample(path)?;
            // A fixed stack buffer includes one overflow-detection byte.
            // Do not allocate a String on every periodic cgroup sample.
            let mut raw=[0u8;129];
            let mut len=0;
            while len<raw.len(){
                match file.read(&mut raw[len..]){
                    Ok(0)=>break,
                    Ok(n)=>len+=n,
                    Err(e) if e.kind()==std::io::ErrorKind::Interrupted=>continue,
                    Err(e)=>return Err(e.into()),
                }
            }
            if len>128{bail!("pressure sample exceeds 128 bytes");}
            let raw=std::str::from_utf8(&raw[..len]).context("invalid pressure sample encoding")?;
            Ok(raw.trim().parse::<u64>().context("invalid pressure sample")?)
        })();
        match result {
            Ok(value)=>{self.update(value);Ok(())},
            Err(e)=>{self.invalidate_sample();Err(e)}
        }
    }
    /// A stopped or failed sampler is not evidence of available memory.
    /// Caller serializes this transition with sampling and cache admission.
    pub fn invalidate_sample(&self){
        if !self.enabled(){return;}
        self.valid.store(false,Ordering::Release);
        self.blocked.store(true,Ordering::Release);
        self.sample_errors.fetch_add(1,Ordering::Relaxed);
    }
    /// Includes invalid samples (fail closed). Unlike rejects(), this
    /// observation does not count a client rejection.
    pub fn under_pressure(&self)->bool {
        self.enabled() && (!self.valid.load(Ordering::Acquire)||self.blocked.load(Ordering::Acquire))
    }
    pub fn rejects(&self,cmd:&[u8])->bool {
        if !self.enabled() {return false;}
        // Keep diagnostic and space-reclaiming commands available. DEL uses
        // metadata-only inspection but still needs transaction headroom.
        if matches!(cmd,b"PING"|b"INFO"|b"DEL"|b"QUIT"|b"AUTH") {return false;}
        if self.under_pressure() {
            self.rejected.fetch_add(1,Ordering::Relaxed);true
        } else {false}
    }
    pub fn info(&self)->String {
        format!("memory_pressure_enabled:{}\r\nmemory_pressure_valid:{}\r\nmemory_pressure_blocked:{}\r\nmemory_sample_bytes:{}\r\nmemory_high_bytes:{}\r\nmemory_low_bytes:{}\r\nmemory_pressure_rejections:{}\r\nmemory_sample_errors:{}\r\n",
            self.enabled() as u8,self.valid.load(Ordering::Acquire) as u8,self.blocked.load(Ordering::Acquire) as u8,
            self.current.load(Ordering::Relaxed),self.high,self.low,self.rejected.load(Ordering::Relaxed),self.sample_errors.load(Ordering::Relaxed))
    }
}
#[cfg(test)]
mod tests {
    use super::*;
    use std::time::Duration;
    #[cfg(unix)]
    #[test]
    fn sample_open_rejects_fifo_without_writer()->Result<()>{
        use std::os::unix::ffi::OsStrExt;
        let path=std::env::temp_dir().join(format!("rustcache-fifo-sample_open_rejects_fifo_without_writer-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos()));
        let raw=std::ffi::CString::new(path.as_os_str().as_bytes())?;
        if unsafe{libc::mkfifo(raw.as_ptr(),0o600)}!=0{return Err(std::io::Error::last_os_error().into());}
        // Directly exercise the post-preflight open path. No FIFO writer
        // exists; a blocking open would never complete.
        let (tx,rx)=std::sync::mpsc::channel();
        let target=path.clone();
        let thread=std::thread::spawn(move||{let _=tx.send(open_sample(&target).is_err());});
        let result=rx.recv_timeout(Duration::from_secs(2));
        let _=std::fs::remove_file(&path);
        assert!(result?);
        thread.join().expect("open worker panicked");
        Ok(())
    }
    #[test]
    fn oversized_sample_fails_closed_instead_of_accepting_prefix()->Result<()> {
        let path=std::env::temp_dir().join(format!("rustcache-sample-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos()));
        let result=(||->Result<()>{
            std::fs::write(&path,"1\n")?;
            let p=Pressure::new(Some(path.clone()),100,80)?;
            p.sample()?;assert!(!p.under_pressure());
            // The first 128 bytes look valid after trimming, but the full
            // sample is malformed. Never accept a truncated numeric prefix.
            std::fs::write(&path,format!("1{}x"," ".repeat(127)))?;
            assert!(p.sample().is_err());assert!(p.under_pressure());
            std::fs::write(&path,"80\n")?;p.sample()?;
            assert!(!p.under_pressure());Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn fixed_buffer_and_invalidated_sampler_fail_closed()->Result<()>{
        let path=std::env::temp_dir().join(format!("rustcache-sample-stack-{}-{}",std::process::id(),std::time::SystemTime::now().duration_since(std::time::UNIX_EPOCH)?.as_nanos()));
        let result=(||->Result<()>{
            let p=Pressure::new(Some(path.clone()),100,80)?;
            std::fs::write(&path,format!("1{}"," ".repeat(127)))?;
            p.sample()?;assert!(!p.under_pressure());
            for raw in [b"".as_slice(),b"\xff".as_slice(),b"18446744073709551616".as_slice(),b"9x".as_slice()]{
                std::fs::write(&path,raw)?;
                assert!(p.sample().is_err());assert!(p.rejects(b"GET"));
            }
            std::fs::write(&path,b"80\n")?;p.sample()?;
            assert!(!p.under_pressure());
            p.invalidate_sample();
            assert!(p.under_pressure());assert!(p.rejects(b"SET"));assert!(!p.rejects(b"DEL"));
            assert!(p.info().contains("memory_pressure_valid:0\r\n"));
            assert_eq!(p.sample_errors.load(Ordering::Relaxed),5);
            std::fs::write(&path,b"81\n")?;p.sample()?;assert!(p.under_pressure());
            std::fs::write(&path,b"80\n")?;p.sample()?;assert!(!p.under_pressure());
            let disabled=Pressure::default();disabled.invalidate_sample();assert!(!disabled.under_pressure());
            Ok(())
        })();
        let _=std::fs::remove_file(path);result
    }
    #[test]
    fn hysteresis_and_admission() -> Result<()> {
        let g=Pressure::new(Some(PathBuf::from("unused")),100,80)?;
        assert!(g.rejects(b"SET"));
        g.update(99);assert!(!g.rejects(b"GET"));
        g.update(100);assert!(g.under_pressure());assert!(g.rejects(b"GET"));assert!(!g.rejects(b"DEL"));
        g.update(81);assert!(g.rejects(b"MSET"));
        g.update(80);assert!(!g.under_pressure());assert!(!g.rejects(b"GET"));
        Ok(())
    }
}

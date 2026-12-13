//! Filesystem capacity admission. This is a snapshot, not a reservation.
//! A concurrent process or filesystem quota can still cause ENOSPC.
use anyhow::{bail,Result};
use std::path::Path;

#[derive(Clone,Copy,Debug,PartialEq,Eq)]
pub struct Space {pub available_bytes:u64,pub total_bytes:u64}
impl Space {
    pub fn admits(self,reserve:u64,incoming:u64)->bool {
        reserve.checked_add(incoming).is_some_and(|required|self.available_bytes>=required)
    }
}
#[cfg(unix)]
pub fn space(path:&Path)->Result<Space>{
    use std::{ffi::CString,mem::MaybeUninit,os::unix::ffi::OsStrExt};
    let path=CString::new(path.as_os_str().as_bytes())?;
    let mut out=MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: path is NUL-terminated and out is writable, correctly aligned.
    // POSIX initializes the structure only on success; check the return first.
    if unsafe {libc::statvfs(path.as_ptr(),out.as_mut_ptr())}!=0 {
        return Err(std::io::Error::last_os_error().into());
    }
    let stat=unsafe {out.assume_init()};
    let unit=if stat.f_frsize==0 {stat.f_bsize as u64}else{stat.f_frsize as u64};
    if unit==0 {bail!("invalid filesystem block size");}
    let total=(stat.f_blocks as u64).checked_mul(unit).ok_or_else(||anyhow::anyhow!("filesystem size overflow"))?;
    let available=(stat.f_bavail as u64).checked_mul(unit).ok_or_else(||anyhow::anyhow!("filesystem available space overflow"))?;
    if available>total {bail!("invalid filesystem capacity sample");}
    Ok(Space{available_bytes:available,total_bytes:total})
}
#[cfg(not(unix))]
pub fn space(_path:&Path)->Result<Space>{bail!("filesystem reserve guard is unsupported on this platform")}

#[cfg(test)]
mod tests {
    use super::*;
    #[test]
    fn reserve_includes_incoming_and_handles_overflow(){
        let s=Space{available_bytes:100,total_bytes:1000};
        assert!(s.admits(80,20));assert!(!s.admits(80,21));assert!(!s.admits(u64::MAX,1));
    }
    #[cfg(unix)]
    #[test]
    fn actual_filesystem_and_invalid_path()->Result<()>{
        let path=std::env::temp_dir();
        let s=space(&path)?;assert!(s.total_bytes>0);assert!(s.available_bytes<=s.total_bytes);
        assert!(space(&path.join("missing\0path")).is_err());Ok(())
    }
}

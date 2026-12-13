//! Local, fixed-scope Linux container telemetry. No socket or DB access.
use anyhow::{bail,ensure,Context,Result};
use std::{collections::BTreeMap,fs::File,io::Read,os::unix::fs::MetadataExt};
const MAX_READ:u64=64*1024;
fn read(path:&str)->Result<String>{
    let mut data=String::new();
    File::open(path).with_context(||format!("open {path}"))?
        .take(MAX_READ+1).read_to_string(&mut data)?;
    ensure!(data.len() as u64<=MAX_READ,"probe input exceeds limit");
    Ok(data)
}
fn events(input:&str)->Result<BTreeMap<String,u64>>{
    let mut out=BTreeMap::new();
    for line in input.lines(){
        let mut parts=line.split_whitespace();
        let key=parts.next().context("missing event name")?;
        ensure!(!key.is_empty()&&key.bytes().all(|b|b.is_ascii_lowercase()||b.is_ascii_digit()||b==b'_'),"invalid event key");
        let value=parts.next().context("missing event count")?.parse::<u64>()?;
        ensure!(parts.next().is_none(),"extra event fields");
        ensure!(out.insert(key.to_owned(),value).is_none(),"duplicate event");
    }
    ensure!(out.contains_key("oom")&&out.contains_key("oom_kill"),"required memory events missing");
    Ok(out)
}
fn memory_values(mut sample:impl FnMut(&str)->Result<String>)->Result<Vec<(&'static str,u64)>>{
    // The cgroup peak is cumulative (unless reset externally). Read current
    // first so concurrent allocation cannot make a valid peak look smaller
    // than current. This is an ordered sample, not an atomic snapshot.
    let fields=[("current_bytes","memory.current"),("peak_bytes","memory.peak"),
        ("limit_bytes","memory.max"),("swap_limit_bytes","memory.swap.max")];
    let mut values=Vec::with_capacity(fields.len());
    for (key,file) in fields {
        let value=sample(file)?.trim().parse::<u64>()?;
        values.push((key,value));
    }
    ensure!(values[0].1<=values[1].1,"inconsistent memory current/peak sample");
    Ok(values)
}
fn memory()->Result<()>{
    let values=memory_values(|file|read(&format!("/sys/fs/cgroup/{file}")))?;
    let counters=events(&read("/sys/fs/cgroup/memory.events")?)?;
    for (key,value) in values{println!("{key}={value}");}
    for (key,value) in counters{println!("event.{key}={value}");}
    Ok(())
}
fn disk()->Result<()>{
    let meta=std::fs::symlink_metadata("/data/rustcache.redb")?;
    ensure!(meta.is_file(),"database is not a regular file");
    let mut space=std::mem::MaybeUninit::<libc::statvfs>::uninit();
    // SAFETY: NUL-terminated constant path, writable statvfs storage;
    // read the result only after a successful libc call.
    if unsafe{libc::statvfs(b"/data\0".as_ptr().cast(),space.as_mut_ptr())}!=0{
        return Err(std::io::Error::last_os_error()).context("statvfs /data");
    }
    let space=unsafe{space.assume_init()};
    let allocated=meta.blocks().checked_mul(512).context("allocated bytes overflow")?;
    let available=(space.f_bavail as u64).checked_mul(space.f_frsize as u64).context("available bytes overflow")?;
    println!("file_length_bytes={}",meta.len());
    println!("allocated_file_bytes={allocated}");
    println!("filesystem_available_bytes={available}");
    Ok(())
}
pub(crate) fn run(operation:&str)->Result<()>{
    match operation{
        "memory"=>memory(),
        "disk"=>disk(),
        "io"=>{print!("{}",read("/sys/fs/cgroup/io.stat")?);Ok(())}
        "pid1-status"=>{print!("{}",read("/proc/1/status")?);Ok(())}
        _=>bail!("unsupported runtime probe operation"),
    }
}
#[cfg(test)]
mod tests{
    use super::*;
    #[test]
    fn memory_sampling_order_and_inconsistent_peak(){
        let mut calls=Vec::new();
        let sample=memory_values(|name|{
            calls.push(name.to_owned());
            Ok(match name{
                "memory.current"=>"90","memory.peak"=>"100",
                "memory.max"=>"128","memory.swap.max"=>"0",
                _=>unreachable!(),
            }.to_owned())
        }).unwrap();
        assert_eq!(calls,["memory.current","memory.peak","memory.max","memory.swap.max"]);
        assert_eq!(sample[0],("current_bytes",90));
        assert_eq!(sample[1],("peak_bytes",100));
        assert!(memory_values(|name|Ok(if name=="memory.current"{"101"}else{"100"}.to_owned())).is_err());
    }
    #[test]
    fn event_contract(){
        let x=events("low 0\nhigh 2\noom 0\noom_kill 0\noom_group_kill 0\n").unwrap();
        assert_eq!(x["high"],2);
        for bad in ["oom 0\n","oom 0\noom_kill 0\noom 1\n","oom -1\noom_kill 0\n",
                    "oom 0\noom_kill 0 extra\n","oom 0\noom_kill 0\nbad/key 0\n"]{
            assert!(events(bad).is_err(),"{bad}");
        }
    }
    #[test]
    fn rejects_arbitrary_paths_and_commands(){
        for bad in ["/etc/passwd","../memory.events","cat","memory.current",""]{
            assert!(run(bad).is_err());
        }
    }
}

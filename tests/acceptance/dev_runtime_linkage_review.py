"""Focused linkage and source evidence for the existing 25 findings.
Read-only static analysis of the already tested archive; no security approval.
"""
import argparse,hashlib,json,pathlib,re,subprocess,tarfile
from cargo_build_inventory import FILES,PREFIX,build_inventory
from runtime_prune_plan import inventory,path_key
from live_library_observation import require,MAX
from runtime_prune_soak import hashfile,load
import image_audit as audit

SHA="b6cb0db9db7bf1622a94dfa1a2cd92a033d0b23c"
IMAGE="sha256:d3b7d029ac5b5197e14b3cf174fb37261d7273718afdacf8ac1476cf05287cde"
SYMBOL=re.compile(r"(?:_Z(?:N|St|n|d|T)|GLIBCXX_|CXXABI_|__cxa_(?!thread_atexit_impl|finalize|atexit|guard)|std::|__gnu_cxx)")
CALLS={
 "glob_regex":r"\b(?:glob64?|globfree64?|regcomp|regexec|regfree)\b",
 "locale_catalog":r"\b(?:catopen|catgets|catclose|wcrtomb|wcsrtombs|setlocale|iconv|CP1255|CP1258|yi_US|LANG|LC_ALL|LOCPATH|NLSPATH|GCONV_PATH)\b",
 "dns":r"\b(?:getaddrinfo|gethostbyname2?|res_query|res_search|res_nquery|lookup_host|ToSocketAddrs|RES_OPTIONS|no-aaaa|RES_NOAAAA)\b",
 "loader_thread":r"\b(?:dlopen|dlmopen|dlsym|ldd|pthread_create|LD_PRELOAD|LD_LIBRARY_PATH|Command::new|process::Command)\b",
 "cpp_link":r"(?:libstdc\+\+|stdc\+\+|libc\+\+|cxx_build|\.cpp\(|\.cpp\b|rustc-link-lib|#\[link\()"
}
def git(candidate,*args):
    return subprocess.check_output(["git","-C",str(candidate),*args],timeout=30)
def extract(archive,rows,wanted):
    out={}
    with tarfile.open(archive,"r:gz") as t:
        m=json.load(t.extractfile("manifest.json"))[0]
        for layer_name in m["Layers"]:
            with tarfile.open(fileobj=t.extractfile(layer_name),mode="r|*") as layer:
                for item in layer:
                    path=path_key(item.name)
                    if path not in wanted or not item.isfile():continue
                    require(0<=item.size<=MAX,"oversized evidence")
                    data=layer.extractfile(item).read()
                    require(len(data)==item.size,"short evidence")
                    if hashlib.sha256(data).hexdigest()==rows[path]["sha256"]:out[path]=data
    require(set(out)==set(wanted),"missing final evidence files")
    return out
def run(a):
    require(git(a.candidate,"rev-parse","HEAD").decode().strip()==SHA,"source SHA")
    reg=load(a.handoff/"dev-advisory-register.json")
    h=reg["manifest"]
    require(len(reg["findings"])==25 and h["candidate_sha"]==SHA and h["image_id"]==IMAGE and
            h["producer_run"]==49091574101 and h["release_authorized"] is False and
            h["security_approval"]=="PENDING","register identity")
    result=load(a.final/"dev-runtime-integration.json");archive=a.final/"physical-image.tar.gz"
    d=result["retained_archive"]
    require(result["candidate_sha"]==SHA and result["image_id"]==IMAGE and result["complete"] is True and
            result["security_approval"]=="PENDING" and result["release_authorized"] is False,"producer identity")
    require(hashfile(archive)==d["sha256"]==h["archive_sha256"] and archive.stat().st_size==d["bytes"] and
            audit.archive_payload_digest(archive)==d["uncompressed_sha256"]==h["uncompressed_archive_sha256"]==result["archive_sha256"],"archive identity")
    paired=load(a.final/"paired-rescan.json")
    require(hashfile(a.final/"paired-rescan.json")==result["paired_rescan_sha256"] and paired["complete"] is True and paired["derived_image_id"]==IMAGE,"paired binding")
    scan=load(a.final/"derived-rescan.json");layers=scan["Metadata"]["DiffIDs"]
    require(hashfile(a.final/"derived-rescan.json")==paired["derived"]["scan_sha256"]==h["scan_sha256"],"scan identity")
    info=audit.validate_scan(scan,IMAGE,{"config_id":IMAGE,"diff_ids":layers})
    require(info["findings"]==25,"unexpected findings")
    rows=inventory(archive,{"archive_identity":{"diff_ids":layers}},image_id=IMAGE)
    server="usr/local/bin/rustcache"
    require(rows[server]["sha256"]==h["server_sha256"]==result["server_sha256"],"server digest")
    raw=extract(archive,rows,set(FILES)|{server})
    lock=git(a.candidate,"show","HEAD:Cargo.lock")
    build=build_inventory({k:raw[k] for k in FILES},{"lock_sha256":hashlib.sha256(lock).hexdigest()},rows[server])
    scripts=[]
    for line in raw[PREFIX+"cargo-build.jsonl"].splitlines():
        msg=json.loads(line)
        if msg["reason"]=="build-script-executed":
            require(isinstance(msg["linked_libs"],list) and isinstance(msg["linked_paths"],list),"invalid build-script links")
            scripts.append({k:msg[k] for k in ("package_id","linked_libs","linked_paths")})
    a.output.mkdir(mode=0o700)
    import tempfile
    with tempfile.TemporaryDirectory(prefix="rc-linkage-") as td:
        p=pathlib.Path(td)/"server";p.write_bytes(raw[server])
        symbols=subprocess.check_output(["readelf","-W","-s",str(p)],text=True,timeout=60)
        sections=subprocess.check_output(["readelf","-W","-S",str(p)],text=True,timeout=60)
        dynamic=subprocess.check_output(["readelf","-W","-d",str(p)],text=True,timeout=60)
        (a.output/"server-symbols.txt").write_text(symbols)
        (a.output/"server-sections.txt").write_text(sections)
        (a.output/"server-dynamic.txt").write_text(dynamic)
    matches=[line.strip() for line in symbols.splitlines() if SYMBOL.search(line)]
    paths=git(a.candidate,"ls-files","-z","crates","Cargo.toml","Cargo.lock","deploy").decode().split("\0")
    paths=[p for p in paths if p and (p.endswith((".rs",".toml",".c",".cc",".cpp",".h",".hpp",".yml",".yaml")) or p.endswith("Dockerfile.v2"))]
    source_hits={k:[] for k in CALLS}
    for path in paths:
        data=git(a.candidate,"show","HEAD:"+path).decode("utf-8",errors="strict")
        for i,line in enumerate(data.splitlines(),1):
            for k,pattern in CALLS.items():
                if re.search(pattern,line):source_hits[k].append({"path":path,"line":i,"text":line.strip()[:500]})
    cpp_packages=sorted({r["name"] for r in build["artifacts"] if re.search(r"(^|[-_])(cxx|cc|cmake|bindgen|cpp|clang)([-_]|$)",r["name"])})
    native_files=[p for p in paths if p.endswith((".c",".cc",".cpp",".h",".hpp"))]
    links=[s for s in scripts if s["linked_libs"] or s["linked_paths"]]
    glibc_files={k:rows.get(k) is not None for k in ("usr/bin/ldd","bin/ldd","usr/bin/sh","bin/sh","usr/lib/locale/locale-archive")}
    report={"candidate_sha":SHA,"image_id":IMAGE,"archive_sha256":h["archive_sha256"],"server_sha256":h["server_sha256"],"scan_sha256":h["scan_sha256"],
            "security_approval":"PENDING","release_authorized":False,"cargo_build":build,"build_scripts":scripts,
            "native_link_directives":links,"cpp_related_package_names":cpp_packages,"workspace_native_source_files":native_files,
            "server_has_full_symtab":bool(re.search(r"\s\.symtab\s",sections)),"cpp_symbol_indicators":matches,
            "source_files_scanned":len(paths),"source_hits":source_hits,"selected_runtime_paths_present":glibc_files,
            "scope":"Exact retained server symbol tables and Cargo messages, direct tracked source text only; no proof of static or transitive nonreachability, no independent approval."}
    # Record each finding without approving a VEX disposition. A clean
    # symbol scan is a supporting observation, not a reachability proof.
    report["finding_count"]=len(reg["findings"])
    report["findings"]=[{**x,"linkage_evidence":"STATIC_OBSERVATION_ONLY","review_status":"PENDING"} for x in reg["findings"]]
    report["register_sha256"]=hashfile(a.handoff/"dev-advisory-register.json")
    with (a.output/"security-linkage-review.json").open("x") as f:json.dump(report,f,indent=2,allow_nan=False)
    print(json.dumps({k:v for k,v in report.items() if k not in ("cargo_build","build_scripts","source_hits")},indent=2),flush=True)
    print("observed Cargo packages:",build["unique_packages"],"source matches:",{k:len(v) for k,v in source_hits.items()},flush=True)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("candidate","final","handoff","output"):p.add_argument("--"+name,type=pathlib.Path,required=True)
    run(p.parse_args())

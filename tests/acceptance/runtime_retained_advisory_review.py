"""Read-only reviewer packet for the exact retained physical V2 experiment.
No ldd, image execution, scan suppression, risk acceptance or release authority.
"""
import argparse, collections, hashlib, json, os, pathlib, re, subprocess, sys, tarfile, tempfile
from live_library_observation import SHA, require, MAX
from runtime_prune_plan import inventory, path_key
from runtime_prune_soak import qualify, hashfile

SOURCE_SHA="7921a9babaec924bf2f0ae743a7d5db1f6c5619c"
RUN=49049453715
IMAGE="sha256:748a7f19b38ff2072e3fb8d40ec68df53b49dbb8be6bc7a5765e766626793a61"
GCC={ "CVE-2026-"+x for x in ("102010","114690","114691","115455","115456","125709","95619") }
GLIBC={
 "CVE-2010-4756":("GLOB",["glob","glob64","globfree","globfree64"]),
 "CVE-2018-20796":("POSIX_REGEX",["regcomp","regexec"]),
 "CVE-2019-9192":("POSIX_REGEX",["regcomp","regexec"]),
 "CVE-2026-145112":("POSIX_REGEX",["regcomp","regexec"]),
 "CVE-2019-1010022":("STACK_GUARD",["pthread_create","__stack_chk_fail"]),
 "CVE-2019-1010023":("LOADER_LDD",["dlopen","dlmopen","dlsym"]),
 "CVE-2019-1010024":("THREAD_ASLR",["pthread_create"]),
 "CVE-2019-1010025":("THREAD_ASLR",["pthread_create"]),
 "CVE-2026-146837":("MESSAGE_CATALOG",["catopen","catgets"]),
 "CVE-2026-146838":("LOCALE_CONVERSION",["wcrtomb","wcsrtombs","setlocale","iconv"]),
 "CVE-2026-148716":("DNS_RESOLVER",["getaddrinfo","gethostbyname","gethostbyname2","res_query","res_search","res_nquery"])
}
SSL={"CVE-2026-121481":("BASE64",["EVP_EncodeBlock"]),"CVE-2026-95690":("DTLS",["DTLS_method","DTLS_server_method","DTLS_client_method","SSL_accept","SSL_connect"])}

def inspect_elf(path):
    env={**os.environ,"LC_ALL":"C"}
    def read(*args):
        return subprocess.check_output(["readelf","-W",*args,str(path)],text=True,env=env,timeout=60)
    dynamic=read("-d")
    symbols=read("--dyn-syms")
    needed=sorted(set(re.findall(r"\(NEEDED\).*?\[([^\]]+)\]",dynamic)))
    imports=sorted({m.group(1).split("@",1)[0] for line in symbols.splitlines()
                    if (m:=re.search(r"\bUND\s+(\S+)",line))})
    return {"needed":needed,"undefined_dynamic_symbols":imports}

def elf_report(archive,rows):
    seen={}
    with tempfile.TemporaryDirectory(prefix="rc-elf-review-") as td, tarfile.open(archive,"r:gz") as outer:
        m=json.load(outer.extractfile("manifest.json"))[0]
        for layer_name in m["Layers"]:
            with tarfile.open(fileobj=outer.extractfile(layer_name),mode="r|*") as layer:
                for entry in layer:
                    key=path_key(entry.name)
                    if not entry.isfile() or rows.get(key,{}).get("kind")!="file":continue
                    require(0<=entry.size<=MAX,"oversized member")
                    with layer.extractfile(entry) as f:
                        blob=f.read()
                    require(len(blob)==entry.size,"short member")
                    sha=hashlib.sha256(blob).hexdigest()
                    if sha!=rows[key]["sha256"] or not blob.startswith(b"\x7fELF"):continue
                    if key in seen:continue
                    p=pathlib.Path(td)/"elf"
                    p.write_bytes(blob)
                    seen[key]={"sha256":sha,**inspect_elf(p)}
        require("usr/local/bin/rustcache" in seen,"missing final server ELF")
    return seen

def main():
    p=argparse.ArgumentParser(description=__doc__)
    p.add_argument("--artifact",type=pathlib.Path,required=True)
    p.add_argument("--candidate",type=pathlib.Path,required=True)
    p.add_argument("--output",type=pathlib.Path,required=True)
    a=p.parse_args()
    require(subprocess.check_output(["git","-C",str(a.candidate),"rev-parse","HEAD"],text=True).strip()==SHA,"candidate checkout")
    sys.path.append(str(a.candidate/"tests"))
    producer,archive,paired,_=qualify(a.artifact,SOURCE_SHA,RUN)
    require(producer["image_id"]==IMAGE,"unexpected derived image")
    rows=inventory(archive,{"archive_identity":{"diff_ids":producer["diff_ids"]}},image_id=IMAGE)
    elf=elf_report(archive,rows)
    server=elf["usr/local/bin/rustcache"]
    raw=json.loads((a.artifact/"derived-rescan.json").read_bytes())
    findings=[]; identities=set()
    for result in raw["Results"]:
        if result.get("Class")!="os-pkgs":continue
        for v in result.get("Vulnerabilities") or []:
            name,advisory=v["PkgName"],v["VulnerabilityID"]
            key=(v["PkgID"],advisory)
            require(key not in identities,"duplicate finding");identities.add(key)
            group,syms="UNCLASSIFIED",[]
            if name in ("gcc-14-base","libgcc-s1") and advisory in GCC:group="LIBSTDCXX_SOURCE_PACKAGE"
            elif name=="libc6" and advisory in GLIBC:group,syms=GLIBC[advisory]
            elif name=="libssl3t64" and advisory in SSL:group,syms=SSL[advisory]
            matches={path:sorted(set(syms)&set(row["undefined_dynamic_symbols"])) for path,row in elf.items()}
            findings.append({"package_id":key[0],"advisory":advisory,"severity":v["Severity"],
                "fixed_version":v.get("FixedVersion") or None,"review_group":group,
                "upstream_reference":"https://security-tracker.debian.org/tracker/"+advisory,
                "symbol_matches":{k:x for k,x in matches.items() if x},
                "disposition":"PENDING_INDEPENDENT_REVIEW"})
    require(len(findings)==paired["comparison"]["remaining_findings"],"finding coverage")
    lock=(a.candidate/"Cargo.lock").read_bytes()
    report={"candidate_sha":SHA,"experiment_source_sha":SOURCE_SHA,"producer_run_id":RUN,"image_id":IMAGE,
        "archive_sha256":hashfile(archive),"derived_scan_sha256":hashfile(a.artifact/"derived-rescan.json"),
        "paired_scan_sha256":hashfile(a.artifact/"paired-rescan.json"),
        "parent_findings":paired["parent"]["findings"],"remaining_findings":len(findings),
        "removed_findings":len(paired["comparison"]["removed_findings"]),
        "new_findings":paired["comparison"]["new_findings"],
        "review_groups":dict(collections.Counter(x["review_group"] for x in findings)),
        "cargo_lock_sha256":hashlib.sha256(lock).hexdigest(),
        "cargo_lock_tls_names":re.findall(r'^name = "(openssl[^"]*|native-tls|rustls[^"]*|ring)"$',lock.decode(),re.M),
        "elf":elf,"findings":sorted(findings,key=lambda f:(f["package_id"],f["advisory"])),
        "security_approval":"PENDING","release_authorized":False,
        "scope":"Static ELF imports and package-source grouping; absence of a direct import is not proof of nonreachability; indirect calls, static code, dynamic loading, configuration and runtime require independent review."}
    with a.output.open("x") as f:json.dump(report,f,indent=2,allow_nan=False)
    print(json.dumps({k:report[k] for k in ("image_id","parent_findings","remaining_findings","removed_findings","new_findings","review_groups","cargo_lock_tls_names","security_approval")},indent=2))
    print("server DT_NEEDED:",json.dumps(server["needed"]))
    print("ELF paths:",json.dumps(sorted(elf)))
    for row in report["findings"]:
        print(row["package_id"],row["advisory"],row["review_group"],json.dumps(row["symbol_matches"],sort_keys=True))
if __name__=="__main__":main()

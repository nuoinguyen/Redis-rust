"""Verify fresh physically pruned candidate, classify findings and soak exact archive."""
import argparse,collections,hashlib,json,os,pathlib,re,subprocess,sys,tarfile,tempfile
SHA="b6cb0db9db7bf1622a94dfa1a2cd92a033d0b23c"
IMAGE="sha256:d3b7d029ac5b5197e14b3cf174fb37261d7273718afdacf8ac1476cf05287cde"
RUN=49091574101
GCC={"CVE-2026-102010","CVE-2026-114690","CVE-2026-114691","CVE-2026-115455","CVE-2026-115456","CVE-2026-125709","CVE-2026-95619"}
GLIBC={"CVE-2010-4756","CVE-2018-20796","CVE-2019-9192","CVE-2026-145112","CVE-2026-146837","CVE-2026-146838","CVE-2026-148716"}
LEGACY={"CVE-2019-1010022","CVE-2019-1010023","CVE-2019-1010024","CVE-2019-1010025"}
def require(ok,msg):
    if not ok:raise ValueError(msg)
def load(p):return json.loads(p.read_bytes())
def hashfile(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def save(p,o):
    with p.open("x") as f:json.dump(o,f,indent=2,allow_nan=False)
def cmd(args,timeout=300):return subprocess.check_output(args,text=True,timeout=timeout).strip()
def main(a):
    candidate=a.candidate.resolve(strict=True)
    require(cmd(["git","-C",str(candidate),"rev-parse","HEAD"])==SHA,"source mismatch")
    sys.path[:0]=[str(candidate/"tests/acceptance"),str(candidate/"tests")]
    import image_audit as audit
    from audited_soak import bind_report
    from v2_release_gate import hardened,dataset,mixed
    from runtime_prune_plan import inventory
    root=a.producer;result=load(root/"dev-runtime-integration.json")
    require(result["candidate_sha"]==SHA and result["image_id"]==IMAGE and result["complete"] is True and result["release_authorized"] is False and result["security_approval"]=="PENDING","producer identity")
    require("error" not in result,"producer error")
    archive=root/"physical-image.tar.gz";d=result["retained_archive"]
    require(d["name"]==archive.name and archive.stat().st_size==d["bytes"] and hashfile(archive)==d["sha256"] and audit.archive_payload_digest(archive)==d["uncompressed_sha256"]==result["archive_sha256"],"archive identity")
    paired=load(root/"paired-rescan.json")
    require(hashfile(root/"paired-rescan.json")==result["paired_rescan_sha256"] and paired["complete"] is True and paired["derived_image_id"]==IMAGE and paired["input_sha256"]["derived"]==result["archive_sha256"],"paired scan binding")
    raw=load(root/"derived-rescan.json")
    require(hashfile(root/"derived-rescan.json")==paired["derived"]["scan_sha256"],"scan digest")
    layers=raw["Metadata"]["DiffIDs"]
    scanned=audit.validate_scan(raw,IMAGE,{"config_id":IMAGE,"diff_ids":layers})
    require(all(paired["derived"][k]==v for k,v in scanned.items()),"scan drift")
    rows=inventory(archive,{"archive_identity":{"diff_ids":layers}},image_id=IMAGE)
    forbidden=("libssl.so","libcrypto.so","libstdc++.so","libgomp.so")
    require(not any(pathlib.PurePosixPath(p).name.startswith(forbidden) for p in rows),"removed library present")
    elf=load(root/"retained-elf.json")
    server="usr/local/bin/rustcache"
    require(server in elf and elf[server]["sha256"]==result["server_sha256"],"server identity")
    require(all(rows[p]["sha256"]==r["sha256"] and not any(n.startswith(forbidden) for n in r["needed"]) for p,r in elf.items()),"retained ELF drift")
    for name,check in (("hardened.json",hardened),("dataset.json",dataset),("mixed.json",lambda x:mixed(x,65))):
        p=root/name;require(hashfile(p)==result["regressions"][name],"regression hash")
        v=load(p);require(v["sha"]==SHA and v["image_id"]==IMAGE and v["complete"] is True,"regression identity");check(v)
    findings=[];keys=set();packages=set()
    for row in raw["Results"]:
        if row.get("Class")!="os-pkgs":continue
        for p in row["Packages"]:packages.add(p["Name"])
        for v in row.get("Vulnerabilities") or []:
            name=v["PkgName"];cve=v["VulnerabilityID"];key=(v["PkgID"],cve)
            require(key not in keys and name in packages,"invalid finding");keys.add(key)
            if name in ("gcc-14-base","libgcc-s1") and cve in GCC:
                proposed="NOT_AFFECTED_CANDIDATE";reason="C++ runtime physically absent; component and static/indirect reachability review still required"
            elif name=="libc6" and cve in GLIBC:
                proposed="APPLICABILITY_REVIEW_REQUIRED";reason="glibc retained; exact source and dynamic reachability need review"
            elif name=="libc6" and cve in LEGACY:
                proposed="RISK_REVIEW_REQUIRED";reason="Historical glibc advisory; confirm upstream disposition and risk on retained version"
            else:
                proposed="UNCLASSIFIED_REVIEW_REQUIRED";reason="No automatic disposition for a new package or advisory"
            findings.append({"package":name,"package_id":v["PkgID"],"installed_version":v["InstalledVersion"],"advisory":cve,"severity":v["Severity"],"fixed_version":v.get("FixedVersion"),"proposed_disposition":proposed,"reason":reason,"status":"PENDING_REVIEW","upstream_reference":"https://security-tracker.debian.org/tracker/"+cve})
    require(len(findings)==scanned["findings"]==result["remaining_findings"],"finding count")
    # Verify existing same-image soak; never rerun a completed soak.
    rawpath=root/"soak.raw.json"
    bound=bind_report(load(rawpath),{"image_id":IMAGE,"image_archive_sha256":result["archive_sha256"],"scan_sha256":paired["derived"]["scan_sha256"]},SHA,RUN,hashfile(rawpath))
    require(bound==load(root/"soak-bound.json"),"bound soak differs")
    require(result["soak_raw_sha256"]==hashfile(rawpath) and result["soak_operations"]==bound["operations"] and result["verified_records"]==bound["verified_records"],"soak report binding")
    a.output.mkdir(mode=0o700)
    manifest={"candidate_sha":SHA,"image_id":IMAGE,"producer_run":RUN,"archive_sha256":d["sha256"],"uncompressed_archive_sha256":result["archive_sha256"],"scan_sha256":paired["derived"]["scan_sha256"],"server_sha256":result["server_sha256"],"remaining_findings":len(findings),"findings_by_severity":scanned["findings_by_severity"],"dispositions":dict(collections.Counter(x["proposed_disposition"] for x in findings)),"security_approval":"PENDING","release_authorized":False,"full_scale":"NOT_RUN","native_nvme":"NOT_RUN"}
    save(a.output/"dev-advisory-register.json",{"manifest":manifest,"findings":findings})
    print(json.dumps(manifest,indent=2),flush=True)
    for x in findings:print(x["package_id"],x["advisory"],x["proposed_disposition"],flush=True)
    if a.register_only:return
    raise ValueError('existing soak already qualified; use --register-only')
    subprocess.run(["docker","load","-i",str(archive)],check=True,timeout=300)
    img=json.loads(cmd(["docker","image","inspect",IMAGE]))[0]
    require(img["Id"]==IMAGE and img["RootFS"]["Layers"]==layers and img["Config"]["User"]=="10001" and img["Config"]["Labels"]["org.opencontainers.image.revision"]==SHA,"loaded identity")
    rawpath=a.output/"soak.raw.json"
    subprocess.run([sys.executable,"-E","-B",str(candidate/"tests/mixed_stress.py"),"--image",IMAGE,"--storage-format","v2","--seconds","1800","--require-image-revision","--output",str(rawpath)],env={**os.environ,"GITHUB_SHA":SHA},cwd=candidate,check=True,timeout=2400)
    bound=bind_report(load(rawpath),{"image_id":IMAGE,"image_archive_sha256":result["archive_sha256"],"scan_sha256":manifest["scan_sha256"]},SHA,RUN,hashfile(rawpath))
    save(a.output/"soak-bound.json",bound)
    print(json.dumps({"soak_operations":bound["operations"],"verified_records":bound["verified_records"],"complete":bound["complete"],"security_approval":"PENDING"},indent=2),flush=True)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for n in ("candidate","producer","output"):p.add_argument("--"+n,type=pathlib.Path,required=True)
    p.add_argument("--register-only",action="store_true")
    main(p.parse_args())

"""Physical OpenSSL removal experiment, based on the already verified 27-finding image.
Fail closed on observed usage, retained dependencies, missing ownership or regression.
Never grants release or review approval.
"""
import argparse,hashlib,json,os,pathlib,subprocess,sys,tempfile,uuid
from live_library_observation import SHA,require,digest
from runtime_prune_plan import inventory,plan_inventory,path_key
from runtime_prune_physical import physical_derive
from runtime_prune_experiment import command,verify_export
from runtime_prune_rescan import rescan
from runtime_prune_soak import qualify,hashfile,load

PARENT="sha256:748a7f19b38ff2072e3fb8d40ec68df53b49dbb8be6bc7a5765e766626793a61"
SOURCE="7921a9babaec924bf2f0ae743a7d5db1f6c5619c"
RUN=49049453715
TARGETS=frozenset(("libssl3t64",))

def check_elf(elf,rows,removed):
    require("usr/local/bin/rustcache" in elf,"missing server ELF")
    for path,row in elf.items():
        require(rows.get(path,{}).get("sha256")==row["sha256"],"ELF evidence hash drift")
    names={pathlib.PurePosixPath(p).name for p in removed}
    for path,row in elf.items():
        if path not in removed:
            require(not names.intersection(row["needed"]),"retained ELF requires removed library: "+path)
    require(any(path.endswith("/libssl.so.3") for path in removed) and any(path.endswith("/libcrypto.so.3") for path in removed),"missing OpenSSL payload")

def run(a):
    candidate=a.candidate.resolve(strict=True)
    require(command(["git","-C",str(candidate),"rev-parse","HEAD"])==SHA,"checkout SHA")
    sys.path.append(str(candidate/"tests"))
    import image_audit
    from v2_release_gate import hardened,dataset,mixed
    from audited_soak import bind_report
    root=a.producer/"prune-experiment"
    report,archive,paired,_=qualify(root,SOURCE,RUN)
    require(report["image_id"]==PARENT,"wrong retained parent")
    require(paired["comparison"]["remaining_findings"]==27,"unexpected original count")
    summary=dict(paired["derived"],archive_identity={"diff_ids":report["diff_ids"]},
                 retained_archive=report["retained_archive"],database_sha256=paired["database_sha256"])
    rows=inventory(archive,summary,image_id=PARENT)
    review=load(a.review)
    require(review["candidate_sha"]==SHA and review["image_id"]==PARENT and
            review["producer_run_id"]==RUN and review["archive_sha256"]==hashfile(archive) and
            review["derived_scan_sha256"]==summary["scan_sha256"] and review["security_approval"]=="PENDING",
            "wrong ELF review subject")
    # Original live observation remains historical evidence, not a new observation
    # on the derived parent. Bind it to the original removal plan and verify
    # every observed ELF byte survived the first physical removal.
    obs=load(a.producer/"runtime-observation.json")
    old_review_path=a.producer/"advisory-review.json"
    old=load(old_review_path)
    oldplan_path=a.producer/"package-removal-plan.json"
    oldplan=load(oldplan_path)
    require(hashfile(oldplan_path)==report["removal_plan_sha256"] and
            hashfile(old_review_path)==oldplan["review_sha256"]==obs["advisory_review_sha256"] and
            obs["complete"] is True and old["release_authorized"] is False and
            old["candidate_sha"]==SHA and old["image_id"]==report["parent_image_id"],
            "original observation lineage")
    observed=set()
    for row in old["observations"]:
        path=path_key(row["path"].removeprefix("/"))
        require(rows.get(path,{}).get("sha256")==row["sha256"],"observed ELF changed")
        observed.add(path)
    raw=load(root/"derived-rescan.json")
    expected={(v["PkgID"],v["VulnerabilityID"]) for result in raw["Results"] if result.get("Class")=="os-pkgs"
              for v in result.get("Vulnerabilities") or [] if v["PkgName"] in TARGETS}
    historical={(v["package_id"],v["advisory"]) for v in old["findings"] if v["package_id"].split("@",1)[0] in TARGETS}
    require(expected==historical and len(expected)==2,"OpenSSL findings changed")
    removal=plan_inventory(raw,summary,rows,observed,old["findings"],targets=TARGETS,parent_image=PARENT,parent_run=RUN)
    removed={r["path"] for r in removal["paths"]}
    check_elf(review["elf"],rows,removed)
    a.output.mkdir(mode=0o700)
    (a.output/"openssl-removal-plan.json").write_text(json.dumps(removal,indent=2,allow_nan=False))
    result={"candidate_sha":SHA,"parent_image_id":PARENT,"producer_run_id":RUN,
            "release_authorized":False,"security_approval":"PENDING","complete":False}
    tag="rustcache-prune-experiment:"+uuid.uuid4().hex
    loaded=False;cid=None;errors=[]
    try:
        with tempfile.TemporaryDirectory(prefix="rc-ssl-prune-") as tmp:
            work=pathlib.Path(tmp);derived=work/"derived.tar"
            iid,layers,physical=physical_derive(archive,summary,removal,derived,tag,rows,parent_image=PARENT,targets=TARGETS,label="openssl-optional-physical")
            result.update(image_id=iid,diff_ids=layers,physical=physical,archive_sha256=hashfile(derived))
            command(["docker","load","-i",str(derived)]);loaded=True
            actual=json.loads(command(["docker","image","inspect",tag]))[0]
            require(actual["Id"]==iid and actual["RootFS"]["Layers"]==layers and actual["Config"]["User"]=="10001" and
                    actual["Config"]["Labels"]["org.opencontainers.image.revision"]==SHA,"derived runtime identity")
            cid=command(["docker","create","--network","none",iid])
            export=work/"export.tar"
            command(["docker","export","-o",str(export),cid])
            retained={p:r["sha256"] for p,r in rows.items() if p not in removed and r["kind"]=="file" and
                      (p.startswith(("usr/","var/lib/dpkg/")) or p in ("etc/passwd","etc/group"))}
            verify_export(export,removed,retained)
            command(["docker","rm","-v",cid]);cid=None
            env={**os.environ,"GITHUB_SHA":SHA}
            for script,name,flags,check,timeout in (
                ("tests/acceptance/hardened_runtime.py","hardened.json",[],hardened,300),
                ("tests/dataset_stress.py","dataset.json",["--dataset-mib","320","--memory-mib","256","--max-peak-overshoot-mib","4","--payload-pattern","shake256","--require-image-revision"],dataset,600),
                ("tests/mixed_stress.py","mixed.json",["--seconds","65","--require-image-revision"],lambda x:mixed(x,65),600)):
                dest=a.output/name
                subprocess.run([sys.executable,"-E","-B",str(candidate/script),"--image",iid,"--storage-format","v2","--output",str(dest),*flags],env=env,cwd=candidate,check=True,timeout=timeout)
                value=load(dest)
                require(value["complete"] is True and value["sha"]==SHA and value["image_id"]==iid,"regression identity")
                check(value);result.setdefault("regressions",{})[name]=hashfile(dest)
            comparison=rescan(a.scanner,archive,derived,summary,iid,layers,a.output,physical=True,parent_image=PARENT,targets=TARGETS)
            require(comparison["complete"] is True,"paired rescan incomplete")
            result.update(paired_rescan_sha256=hashfile(a.output/"paired-rescan.json"),
                          parent_findings=comparison["parent"]["findings"],remaining_findings=comparison["derived"]["findings"],
                          removed_findings=len(comparison["comparison"]["removed_findings"]),new_findings=comparison["comparison"]["new_findings"])
            result["retained_archive"]=image_audit.retain_archive(derived,a.output/"physical-image.tar.gz",result["archive_sha256"])
            print(json.dumps({k:result[k] for k in ("image_id","parent_findings","remaining_findings","removed_findings","new_findings")},indent=2),flush=True)
            # A new image needs its own soak. No rebuild or rerun of the prior image.
            raw_path=a.output/"openssl-soak.raw.json"
            subprocess.run([sys.executable,"-E","-B",str(candidate/"tests/mixed_stress.py"),"--image",iid,"--storage-format","v2","--seconds","1800","--require-image-revision","--output",str(raw_path)],env=env,cwd=candidate,check=True,timeout=2400)
            validated=bind_report(load(raw_path),{"image_id":iid,"image_archive_sha256":result["archive_sha256"],"scan_sha256":comparison["derived"]["scan_sha256"]},SHA,int(os.environ["GITHUB_RUN_ID"]),hashfile(raw_path))
            result.update(soak_raw_sha256=hashfile(raw_path),soak_operations=validated["operations"],verified_records=validated["verified_records"],complete=True)
    except Exception as exc:
        result["error"]=str(exc);raise
    finally:
        if cid:
            try:command(["docker","rm","-f","-v",cid])
            except Exception as exc:errors.append(str(exc))
        if loaded:
            try:command(["docker","image","rm",tag])
            except Exception as exc:errors.append(str(exc))
        if errors:result.update(complete=False,cleanup_errors=errors)
        with (a.output/"openssl-experiment.json").open("x") as f:json.dump(result,f,indent=2,allow_nan=False)
        if errors:raise RuntimeError("cleanup failed")
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("candidate","producer","review","scanner","output"):
        p.add_argument("--"+name,type=pathlib.Path,required=True)
    run(p.parse_args())

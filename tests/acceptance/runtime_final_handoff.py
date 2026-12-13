"""Stage the verified final experimental V2 runtime for independent review.
No Docker execution, rebuild, vulnerability waiver, or production promotion.
"""
import argparse,collections,json,pathlib,subprocess,sys,tarfile
from live_library_observation import SHA,require
from runtime_prune_plan import inventory as filesystem
from runtime_prune_rescan import compare,inventory
from runtime_prune_soak import qualify,hashfile,load
from runtime_retained_advisory_review import GCC,GLIBC
from runtime_ssl_prune import PARENT,SOURCE,RUN,TARGETS,check_elf

FINAL="sha256:371164c4eebc3fa5a72b00b56532f227ea42ccd63c5260dc4193dfe2afc12d37"
FINAL_RUN=49050717974
FINAL_ARTIFACT=16650407165
FINAL_SOURCE="5c15d7eadfb4dd5e744c4c1c1ec69e9ceca7aefe"

def run(a):
    require(subprocess.check_output(["git","-C",str(a.candidate),"rev-parse","HEAD"],text=True).strip()==SHA,"candidate checkout")
    sys.path.append(str(a.candidate/"tests"))
    import image_audit as audit
    from audited_soak import bind_report
    from v2_release_gate import hardened,dataset,mixed
    previous,prior_archive,prior_scan,_=qualify(a.previous/"prune-experiment",SOURCE,RUN)
    require(previous["image_id"]==PARENT,"parent image mismatch")
    review=load(a.review)
    require(review["candidate_sha"]==SHA and review["image_id"]==PARENT and
            review["producer_run_id"]==RUN and review["archive_sha256"]==hashfile(prior_archive) and
            review["derived_scan_sha256"]==prior_scan["derived"]["scan_sha256"] and
            review["security_approval"]=="PENDING","prior ELF review identity")
    r=a.final
    result=load(r/"openssl-experiment.json")
    require(result["complete"] is True and result["release_authorized"] is False and result["security_approval"]=="PENDING" and
            not any(k in result for k in ("error","cleanup_errors")) and result["candidate_sha"]==SHA and
            result["parent_image_id"]==PARENT and result["image_id"]==FINAL and result["producer_run_id"]==RUN,
            "final experiment identity")
    d=result["retained_archive"];archive=r/"physical-image.tar.gz"
    require(d["name"]==archive.name and archive.stat().st_size==d["bytes"] and hashfile(archive)==d["sha256"] and
            audit.archive_payload_digest(archive)==d["uncompressed_sha256"]==result["archive_sha256"],"archive integrity")
    with tarfile.open(archive,"r:gz") as t:
        manifests=json.load(t.extractfile("manifest.json"));require(len(manifests)==1,"manifest count")
        cfg=json.load(t.extractfile(manifests[0]["Config"]))
        labels=cfg["config"]["Labels"]
        require(labels["org.opencontainers.image.revision"]==SHA and labels["org.rustcache.runtime.experiment"]=="openssl-optional-physical" and
                labels["org.rustcache.runtime.parent-image"]==PARENT and cfg["config"]["User"]=="10001" and
                cfg["config"]["Entrypoint"]==["/usr/local/bin/rustcache"],"runtime config drift")
    oldrows=filesystem(prior_archive,{"archive_identity":{"diff_ids":previous["diff_ids"]}},image_id=PARENT)
    rows=filesystem(archive,{"archive_identity":{"diff_ids":result["diff_ids"]}},image_id=FINAL)
    plan=load(r/"openssl-removal-plan.json")
    require(plan["image_id"]==PARENT and plan["candidate_sha"]==SHA and plan["release_authorized"] is False and
            plan["remove_packages"]==sorted(TARGETS) and plan["scan_sha256"]==prior_scan["derived"]["scan_sha256"],"plan identity")
    removed={row["path"] for row in plan["paths"]}
    require(len(removed)==len(plan["paths"]) and bool(removed) and removed<=oldrows.keys(),"removal list")
    require(rows=={k:v for k,v in oldrows.items() if k not in removed},"retained filesystem drift")
    check_elf(review["elf"],oldrows,removed)
    elf={p:x for p,x in review["elf"].items() if p not in removed}
    require(all(rows[p]["sha256"]==x["sha256"] for p,x in elf.items()),"ELF identity drift")
    require(not any(pathlib.PurePosixPath(p).name.startswith(("libssl.so","libcrypto.so","libstdc++.so","libgomp.so")) for p in rows),"removed runtime alias present")
    paired=load(r/"paired-rescan.json")
    require(hashfile(r/"paired-rescan.json")==result["paired_rescan_sha256"] and paired["complete"] is True and
            paired["release_authorized"] is False and paired["parent_image_id"]==PARENT and paired["derived_image_id"]==FINAL and
            paired["input_sha256"]["parent"]==hashfile(prior_archive) and paired["input_sha256"]["derived"]==result["archive_sha256"],
            "paired scan identity")
    scans={}
    for name,iid,layers in (("parent",PARENT,previous["diff_ids"]),("derived",FINAL,result["diff_ids"])):
        path=r/(name+"-rescan.json");require(hashfile(path)==paired[name]["scan_sha256"],"scan digest")
        raw=load(path);info=audit.validate_scan(raw,iid,{"config_id":iid,"diff_ids":layers})
        require(all(paired[name][k]==v for k,v in info.items()),"scan summary drift")
        scans[name]=raw
    delta=compare(scans["parent"],scans["derived"],targets=TARGETS)
    require(all(paired["comparison"][k]==v for k,v in delta.items() if k!="scope"),"paired delta drift")
    require(paired["parent"]["findings"]==27 and delta["remaining_findings"]==25 and len(delta["removed_findings"])==2 and delta["new_findings"]==0,"unexpected scan counts")
    for name,check in (("hardened.json",hardened),("dataset.json",dataset),("mixed.json",lambda x:mixed(x,65))):
        p=r/name;require(hashfile(p)==result["regressions"][name],"regression hash")
        value=load(p);require(value["complete"] is True and value["sha"]==SHA and value["image_id"]==FINAL,"regression identity")
        check(value)
    p=r/"openssl-soak.raw.json";require(hashfile(p)==result["soak_raw_sha256"],"soak digest")
    bound=bind_report(load(p),{"image_id":FINAL,"image_archive_sha256":result["archive_sha256"],
                       "scan_sha256":paired["derived"]["scan_sha256"]},SHA,FINAL_RUN,hashfile(p))
    require(bound["operations"]==result["soak_operations"] and bound["verified_records"]==result["verified_records"],"soak summary mismatch")
    packages,findings=inventory(scans["derived"])
    prior={(x["package_id"],x["advisory"]):x for x in review["findings"]}
    entries=[]
    for (pkg,cve),v in sorted(findings.items()):
        name=packages[pkg];require((pkg,cve) in prior,"unreviewed new finding")
        if name in ("gcc-14-base","libgcc-s1") and cve in GCC:
            group="GCC_SOURCE_PACKAGE";symbols=[]
            proposed="NOT_AFFECTED_CANDIDATE"
            reason="Affected C++ library physically absent; static/indirect reachability and upstream component mapping still require independent review."
        elif name=="libc6" and cve in GLIBC:
            group,symbols=GLIBC[cve]
            proposed="REVIEW_REQUIRED"
            reason="Retained glibc. Static import evidence alone cannot exclude reachability or establish a fix."
        else:raise ValueError("unclassified advisory")
        matches={p:sorted(set(symbols)&set(x["undefined_dynamic_symbols"])) for p,x in elf.items()}
        entries.append({"package_id":pkg,"advisory":cve,**v,"group":group,
                        "symbol_matches":{p:x for p,x in matches.items() if x},"proposed_disposition":proposed,
                        "reason":reason,"status":"PENDING_INDEPENDENT_REVIEW",
                        "upstream_reference":"https://security-tracker.debian.org/tracker/"+cve})
    require(collections.Counter(packages[x["package_id"]] for x in entries)=={"gcc-14-base":7,"libgcc-s1":7,"libc6":11},"unexpected finding distribution")
    manifest={"candidate_sha":SHA,"image_id":FINAL,"archive_sha256":hashfile(archive),
              "uncompressed_archive_sha256":result["archive_sha256"],"archive_bytes":archive.stat().st_size,
              "source_workflow_sha":FINAL_SOURCE,"source_workflow_run_id":FINAL_RUN,"artifact_id":FINAL_ARTIFACT,
              "scan_sha256":paired["derived"]["scan_sha256"],"regression_sha256":result["regressions"],
              "soak_raw_sha256":hashfile(p),"soak_operations":bound["operations"],"verified_records":bound["verified_records"],
              "server_sha256":elf["usr/local/bin/rustcache"]["sha256"],"server_needed":elf["usr/local/bin/rustcache"]["needed"],
              "retained_package_count":len(packages),"findings_by_severity":paired["derived"]["findings_by_severity"],
              "remaining_findings":len(entries),"security_status":"REVIEW_REQUIRED","security_approval":"PENDING",
              "full_scale":"NOT_RUN","native_nvme":"NOT_RUN","release_authorized":False,
              "status":"STAGED_FOR_INDEPENDENT_REVIEW_ONLY"}
    a.output.mkdir(mode=0o700)
    for name,value in (("runtime-handoff.json",manifest),("final-advisory-register.json",{"manifest":manifest,"findings":entries})):
        with (a.output/name).open("x") as f:json.dump(value,f,indent=2,allow_nan=False)
    print(json.dumps(manifest,indent=2),flush=True)
    for e in entries:print(e["package_id"],e["advisory"],e["proposed_disposition"],json.dumps(e["symbol_matches"],sort_keys=True))
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("candidate","previous","review","final","output"):p.add_argument("--"+name,type=pathlib.Path,required=True)
    run(p.parse_args())

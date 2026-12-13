"""Apply previously measured physical removals to a freshly built Dev candidate.
All package ownership, retained bytes, ELF dependencies and runtime evidence
are checked again. No advisory suppression or release authorization.
"""
import argparse,hashlib,json,os,pathlib,posixpath,re,subprocess,sys,tarfile,tempfile,uuid
SHA="b6cb0db9db7bf1622a94dfa1a2cd92a033d0b23c"
TOOLS="5c15d7eadfb4dd5e744c4c1c1ec69e9ceca7aefe"
ORIGINAL="a052011bb61431d4bef173cdff62ab10381844da"
TARGETS=frozenset(("libstdc++6","libgomp1","libssl3t64"))
def require(ok,msg):
    if not ok:raise ValueError(msg)
def cmd(args,**kw):
    return subprocess.check_output(args,text=True,timeout=kw.pop("timeout",300),**kw).strip()
def load(p):return json.loads(p.read_bytes())
def hashfile(p):
    with p.open("rb") as f:return hashlib.file_digest(f,"sha256").hexdigest()
def save(p,o):p.write_text(json.dumps(o,indent=2,allow_nan=False)+"\n")
def main(a):
    candidate=a.candidate.resolve(strict=True);tools=a.tools.resolve(strict=True)
    require(cmd(["git","-C",str(candidate),"rev-parse","HEAD"])==SHA,"candidate SHA")
    require(cmd(["git","-C",str(tools),"rev-parse","HEAD"])==TOOLS,"filter tool SHA")
    # Pin the same base inputs as the previously reviewed recipe.
    recipe="deploy/Dockerfile.v2"
    require((candidate/recipe).read_text()==(tools/recipe).read_text(),"runtime recipe changed")
    sys.path[:0]=[str(tools/"tests/acceptance"),str(candidate/"tests/acceptance"),str(candidate/"tests")]
    from runtime_prune_plan import inventory,path_key,fields,terms,STATUS
    from runtime_prune_physical import physical_derive
    from runtime_prune_experiment import verify_export
    from runtime_prune_rescan import rescan
    import image_audit
    from cargo_build_inventory import build_inventory,FILES
    from v2_release_gate import hardened,dataset,mixed
    from audited_soak import bind_report
    plans=[load(a.gcc_plan),load(a.ssl_plan)]
    require([set(p["remove_packages"]) for p in plans]==[{"libstdc++6","libgomp1"},{"libssl3t64"}],"historical target set")
    require(all(p["candidate_sha"]==ORIGINAL and p["release_authorized"] is False for p in plans),"historical plan identity")
    require(plans[0]["image_id"]=="sha256:b6977862b2ec3d15644ba6a443fbc92d688f5b93106d4f17f56d3cff1dbc6b8a" and plans[1]["image_id"]=="sha256:748a7f19b38ff2072e3fb8d40ec68df53b49dbb8be6bc7a5765e766626793a61","historical parent identity")
    planned={r["path"]:r for p in plans for r in p["paths"]}
    require(len(planned)==sum(len(p["paths"]) for p in plans),"overlapping plan")
    require(all(r["package"] in TARGETS for r in planned.values()),"invalid removal owner")
    require(all(not k.startswith(("usr/local/","usr/share/rustcache/")) for k in planned),"application removal forbidden")
    a.output.mkdir(mode=0o700)
    report={"candidate_sha":SHA,"filter_tool_sha":TOOLS,"security_approval":"PENDING","release_authorized":False,"complete":False,"plan_sha256":[hashfile(a.gcc_plan),hashfile(a.ssl_plan)]}
    tag="rustcache-dev-parent:"+uuid.uuid4().hex;derived_tag="rustcache-dev-derived:"+uuid.uuid4().hex
    cid=None
    try:
        with tempfile.TemporaryDirectory(prefix="rc-dev-runtime-") as tmp:
            work=pathlib.Path(tmp)
            subprocess.run(["docker","build","--pull","--label","org.opencontainers.image.revision="+SHA,"-t",tag,"-f",str(candidate/recipe),str(candidate)],check=True,timeout=1200)
            parent=json.loads(cmd(["docker","image","inspect",tag]))[0];parent_id=parent["Id"]
            parent_tar=work/"parent.tar";cmd(["docker","save","-o",str(parent_tar),tag])
            identity=image_audit.archive_identity(parent_tar,parent,SHA,"v2")
            require(identity["config_id"]==parent_id,"parent config identity")
            summary={"archive_identity":identity,"database_sha256":load(a.old_pair)["database_sha256"]}
            archive=work/"parent.tar.gz"
            summary["retained_archive"]=image_audit.retain_archive(parent_tar,archive,hashfile(parent_tar))
            rows=inventory(archive,summary,image_id=parent_id)
            # Exact metadata and retained dependency guards on fresh parent.
            packages={k[len(STATUS):]:fields(v["metadata"]) for k,v in rows.items() if k.startswith(STATUS) and not k.endswith(".md5sums") and v.get("metadata")}
            require(TARGETS<=packages.keys(),"missing target package")
            require({"libc6","libgcc-s1","gcc-14-base"}<=packages.keys(),"missing retained native package")
            blocked=set(TARGETS)
            for name in TARGETS:
                meta=packages[name]
                require(meta["Package"]==name and meta.get("Essential","no")=="no" and meta.get("Protected","no")=="no","protected target")
                blocked.update(terms(meta.get("Provides","")))
            for name,meta in packages.items():
                if name not in TARGETS:
                    require(not any(terms(meta.get(k,""))&blocked for k in ("Depends","Pre-Depends")),"retained reverse dependency: "+name)
            # No retained alias may resolve directly into removed paths.
            for path,row in rows.items():
                if row["kind"]=="symlink" and path not in planned:
                    target=row["target"];resolved=posixpath.normpath(target.lstrip("/") if target.startswith("/") else posixpath.join(posixpath.dirname(path),target))
                    require(resolved not in planned,"retained alias points to removal")
            cid=cmd(["docker","create","--network","none",parent_id]);export=work/"parent-export.tar"
            cmd(["docker","export","-o",str(export),cid]);cmd(["docker","rm","-v",cid]);cid=None
            # Inspect every actual retained ELF, not only the new executable.
            names={pathlib.PurePosixPath(p).name for p in planned}
            elf={};builder={}
            with tarfile.open(export,"r:") as tar:
                for entry in tar:
                    path=path_key(entry.name)
                    if path in planned or not entry.isfile():continue
                    with tar.extractfile(entry) as f:
                        prefix=f.read(4)
                        if path not in FILES and prefix!=b"\x7fELF":continue
                        require(entry.size<=64*1024*1024,"oversize evidence")
                        blob=prefix+f.read()
                    require(hashlib.sha256(blob).hexdigest()==rows[path]["sha256"],"export hash drift")
                    if path in FILES:builder[path]=blob
                    if prefix!=b"\x7fELF":continue
                    elf_file=work/"elf";elf_file.write_bytes(blob)
                    dynamic=cmd(["readelf","-dW",str(elf_file)])
                    needed=re.findall(r"Shared library: \[([^\]]+)\]",dynamic)
                    require(not set(needed)&names,"retained ELF needs removed library: "+path)
                    elf[path]={"sha256":rows[path]["sha256"],"needed":needed}
            server="usr/local/bin/rustcache"
            require(server in elf and len(elf)>1,"missing ELF evidence")
            build=build_inventory(builder,{"lock_sha256":hashfile(candidate/"Cargo.lock")},elf[server])
            save(a.output/"retained-elf.json",elf);save(a.output/"cargo-build-inventory.json",build)
            derived=work/"derived.tar"
            iid,layers,physical=physical_derive(archive,summary,{"paths":list(planned.values())},derived,derived_tag,rows,parent_image=parent_id,targets=TARGETS,label="dev-reviewed-physical")
            report.update(parent_image_id=parent_id,image_id=iid,physical=physical,archive_sha256=hashfile(derived),server_sha256=elf[server]["sha256"])
            cmd(["docker","load","-i",str(derived)],timeout=300)
            img=json.loads(cmd(["docker","image","inspect",derived_tag]))[0]
            require(img["Id"]==iid and img["RootFS"]["Layers"]==layers and img["Config"]["User"]=="10001" and img["Config"]["Labels"]["org.opencontainers.image.revision"]==SHA,"derived identity")
            cid=cmd(["docker","create","--network","none",iid]);final_export=work/"final-export.tar"
            cmd(["docker","export","-o",str(final_export),cid])
            retained={p:r["sha256"] for p,r in rows.items() if p not in planned and r["kind"]=="file" and (p.startswith(("usr/","var/lib/dpkg/")) or p in ("etc/passwd","etc/group"))}
            verify_export(final_export,set(planned),retained);cmd(["docker","rm","-v",cid]);cid=None
            paired=rescan(a.scanner,archive,derived,summary,iid,layers,a.output,physical=True,parent_image=parent_id,targets=TARGETS)
            require(paired["complete"] is True,"paired scan incomplete")
            # Verify fresh scanner ownership for every removed package payload,
            # not just the previously pinned historical plan.
            raw=load(a.output/"parent-rescan.json")
            found={}
            for result in raw["Results"]:
                if result.get("Class")!="os-pkgs":continue
                for p in result["Packages"]:
                    if p["Name"] not in TARGETS:continue
                    require(p["Name"] not in found,"duplicate target")
                    found[p["Name"]]={path_key(f.removeprefix("/")) for f in p["InstalledFiles"]}
            require(set(found)==TARGETS,"missing scanner package ownership")
            for name,files in found.items():
                expected={p for p,r in planned.items() if r["package"]==name and r["kind"]=="file" and not p.startswith(STATUS)}
                require(files==expected,"fresh package ownership differs: "+name)
            report.update(paired_rescan_sha256=hashfile(a.output/"paired-rescan.json"),parent_findings=paired["parent"]["findings"],remaining_findings=paired["derived"]["findings"],new_findings=paired["comparison"]["new_findings"])
            env={**os.environ,"GITHUB_SHA":SHA}
            for script,name,flags,check,timeout in (
                ("tests/acceptance/hardened_runtime.py","hardened.json",[],hardened,300),
                ("tests/dataset_stress.py","dataset.json",["--dataset-mib","320","--memory-mib","256","--max-peak-overshoot-mib","4","--payload-pattern","shake256","--require-image-revision"],dataset,600),
                ("tests/mixed_stress.py","mixed.json",["--seconds","65","--require-image-revision"],lambda x:mixed(x,65),600)):
                dest=a.output/name
                subprocess.run([sys.executable,"-E","-B",str(candidate/script),"--image",iid,"--storage-format","v2","--output",str(dest),*flags],env=env,cwd=candidate,check=True,timeout=timeout)
                value=load(dest);require(value["complete"] is True and value["sha"]==SHA and value["image_id"]==iid,"regression identity")
                check(value);report.setdefault("regressions",{})[name]=hashfile(dest)
            report["retained_archive"]=image_audit.retain_archive(derived,a.output/"physical-image.tar.gz",report["archive_sha256"])
            # Bind a fresh 30-minute soak to the exact newly scanned image.
            # Retain the scan/regression archive before executing the soak.
            raw_path=a.output/"soak.raw.json"
            subprocess.run([sys.executable,"-E","-B",str(candidate/"tests/mixed_stress.py"),"--image",iid,"--storage-format","v2","--seconds","1800","--require-image-revision","--output",str(raw_path)],env=env,cwd=candidate,check=True,timeout=2400)
            bound=bind_report(load(raw_path),{"image_id":iid,"image_archive_sha256":report["archive_sha256"],"scan_sha256":paired["derived"]["scan_sha256"]},SHA,int(os.environ["GITHUB_RUN_ID"]),hashfile(raw_path))
            save(a.output/"soak-bound.json",bound)
            report.update(soak_operations=bound["operations"],verified_records=bound["verified_records"],soak_raw_sha256=hashfile(raw_path))
            report["complete"]=True
            print(json.dumps({k:report[k] for k in ("candidate_sha","image_id","parent_findings","remaining_findings","new_findings","soak_operations","verified_records","complete","security_approval")},indent=2),flush=True)
    except Exception as e:report["error"]=str(e);raise
    finally:
        if cid:subprocess.run(["docker","rm","-f","-v",cid],check=False)
        for name in (tag,derived_tag):subprocess.run(["docker","image","rm",name],check=False)
        save(a.output/"dev-runtime-integration.json",report)
if __name__=="__main__":
    p=argparse.ArgumentParser(description=__doc__)
    for name in ("candidate","tools","gcc-plan","ssl-plan","old-pair","scanner","output"):
        p.add_argument("--"+name,type=pathlib.Path,required=True)
    main(p.parse_args())

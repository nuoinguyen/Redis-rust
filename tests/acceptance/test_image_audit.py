import copy,datetime,hashlib,io,json,pathlib,tarfile,tempfile,unittest
from image_audit import validate_scan,validate_db,archive_identity,upgraded_recipe,recipe_path,original_runtime_base,triage_findings,retain_archive,verify_retained_archive,digest
import ast
class ImageAuditTests(unittest.TestCase):
    def test_source_has_one_entrypoint_and_unique_definitions(self):
        source=pathlib.Path(__file__).with_name('image_audit.py').read_text()
        tree=ast.parse(source)
        names=[node.name for node in tree.body if isinstance(node,(ast.FunctionDef,ast.AsyncFunctionDef,ast.ClassDef))]
        self.assertEqual(len(names),len(set(names)))
        entries=[node for node in tree.body if isinstance(node,ast.If)
                 and isinstance(node.test,ast.Compare)
                 and isinstance(node.test.left,ast.Name)
                 and node.test.left.id=='__name__']
        self.assertEqual(len(entries),1)
        self.assertIs(tree.body[-1],entries[0])
    def test_format_recipe(self):
        root=pathlib.Path('/candidate')
        self.assertEqual(recipe_path(root,'v1'),root/'deploy/Dockerfile')
        self.assertEqual(recipe_path(root,'v2'),root/'deploy/Dockerfile.v2')
        with self.assertRaises(ValueError):recipe_path(root,'unknown')
    def test_original_recipe_base(self):
        self.assertEqual(original_runtime_base('FROM rust:1-bookworm AS build\nFROM debian:trixie-slim\nUSER 10001\n'),'trixie')
        self.assertEqual(original_runtime_base('FROM debian:bookworm-slim\n'),'bookworm')
        with self.assertRaises(ValueError):original_runtime_base('FROM debian:unknown\n')
        with self.assertRaises(ValueError):original_runtime_base('FROM debian:bookworm-slim\nFROM debian:trixie-slim\n')
        self.assertEqual(original_runtime_base('FROM  debian:trixie-slim  \r\n'),'trixie')
        with self.assertRaises(ValueError):original_runtime_base('FROM debian:trixie-slim AS extra\n')
        with self.assertRaises(ValueError):original_runtime_base('FROM debian:bookworm-slim\nFROM debian:unknown\n')
        self.assertIn('FROM debian:bookworm-slim\n',upgraded_recipe('FROM  debian:trixie-slim  \r\nUSER 10001\n'))
    def test_experiment_inventory_whiteouts_and_busybox(self):
        from runtime_experiment import layer_inventory
        import hashlib
        blob=b'\x7fELF BusyBox v1.37.0\x00'
        def layer(entries,rows):
            stream=io.BytesIO()
            with tarfile.open(fileobj=stream,mode='w') as tar:
                for path,data in entries:
                    member=tarfile.TarInfo(path)
                    if isinstance(data,str):
                        member.type=tarfile.SYMTYPE;member.linkname=data
                        tar.addfile(member)
                    else:
                        member.size=len(data);tar.addfile(member,io.BytesIO(data))
            stream.seek(0)
            with tarfile.open(fileobj=stream,mode='r|*') as tar:layer_inventory(tar,rows)
        rows={}
        layer([('busybox/busybox',blob),('busybox/cat','/busybox/busybox')],rows)
        self.assertEqual(rows['busybox/busybox']['embedded_version'],'1.37.0')
        self.assertEqual(rows['busybox/busybox']['sha256'],hashlib.sha256(blob).hexdigest())
        self.assertEqual(rows['busybox/cat']['symlink'],'/busybox/busybox')
        layer([('busybox/.wh.cat',b'')],rows)
        self.assertNotIn('busybox/cat',rows)
        with self.assertRaises(ValueError):layer([('busybox/cat','/bin/other')],rows)
        with self.assertRaises(ValueError):layer([('busybox/busybox',b'bad')],rows)
    def test_shell_free_inventory_rejects_known_shell_paths(self):
        from runtime_experiment import validate_components,EXECUTABLE,DEBUG_TARGETS,SHELL_TARGETS
        clean={EXECUTABLE:{'sha256':'a'*64,'bytes':123}}
        validate_components(clean,True)
        with self.assertRaises(ValueError):validate_components({},True)
        for name in DEBUG_TARGETS+SHELL_TARGETS:
            with self.assertRaises(ValueError):validate_components(dict(clean,**{name:{'present':True}}),True)
        with self.assertRaises(ValueError):validate_components(clean,False)
    def test_signature_claim_subject(self):
        from verify_runtime_signature import validate_claims
        digest='sha256:'+'a'*64
        ref='gcr.io/distroless/cc-debian13@'+digest
        claim={'critical':{'type':'cosign container image signature','image':{'docker-manifest-digest':digest}}}
        self.assertEqual(validate_claims([claim],ref),1)
        for bad in ([],{},[dict(claim,critical={'type':'other','image':{'docker-manifest-digest':digest}})]):
            with self.assertRaises(ValueError):validate_claims(bad,ref)
        with self.assertRaises(ValueError):validate_claims([claim],ref[:-1]+'b')
    def test_cargo_build_inventory_binding(self):
        from cargo_build_inventory import PREFIX,build_inventory
        server={'id':'path+file:///src/crates/rustcache-server#0.1.8','name':'rustcache-server','version':'0.1.8','source':None}
        dep={'id':'registry+https://example.invalid#dep@1.0.0','name':'dep','version':'1.0.0','source':'registry+https://example.invalid'}
        def artifact(pkg,name,kind,features,exe=None):
            return {'reason':'compiler-artifact','package_id':pkg['id'],'target':{'name':name,'kind':kind},
                    'features':features,'executable':exe}
        messages=[artifact(dep,'dep',['lib'],[]),artifact(server,'rustcache',['bin'],['experimental-v2'],'/src/target/release/rustcache'),
                  {'reason':'build-finished','success':True}]
        lock='a'*64;binary='b'*64
        raw={PREFIX+'cargo-build.jsonl':b'\n'.join(json.dumps(m).encode() for m in messages),
             PREFIX+'cargo-metadata.json':json.dumps({'version':1,'packages':[server,dep]}).encode(),
             PREFIX+'sha256sums':f'{lock}  Cargo.lock\n{binary}  target/release/rustcache\n'.encode(),
             PREFIX+'rustc.txt':b'rustc 1.85.0\nhost: x86_64-unknown-linux-gnu\n'}
        summary={'lock_sha256':lock};exe={'sha256':binary}
        result=build_inventory(raw,summary,exe)
        self.assertEqual(result['unique_packages'],2)
        self.assertEqual(result['post_link_dependency_census'],'NOT_VERIFIED')
        with self.assertRaises(ValueError):build_inventory(raw,summary,{'sha256':'c'*64})
        with self.assertRaises(ValueError):build_inventory(dict(raw,**{PREFIX+'cargo-build.jsonl':raw[PREFIX+'cargo-build.jsonl'].splitlines()[0]}),summary,exe)
        with self.assertRaises(ValueError):build_inventory(dict(raw,**{PREFIX+'cargo-build.jsonl':raw[PREFIX+'cargo-build.jsonl']+b'\n'+json.dumps(messages[0]).encode()}),summary,exe)
    def test_scoped_runtime_sbom(self):
        from runtime_sbom import build_sbom,package_components
        pkg={'ID':'libfoo@1:2.0-1','Name':'libfoo','Arch':'amd64',
             'Identifier':{'PURL':'pkg:deb/debian/libfoo@2.0-1?arch=amd64&epoch=1'}}
        image='sha256:'+'a'*64;layers=['sha256:'+'b'*64]
        raw={'Metadata':{'ImageID':image,'DiffIDs':layers},'Results':[{'Class':'os-pkgs','Packages':[pkg]}]}
        data=json.dumps(raw).encode()
        summary={'scan_sha256':hashlib.sha256(data).hexdigest(),'image_id':image,'candidate_sha':'c'*40,
                 'image_archive_sha256':'d'*64,'archive_identity':{'diff_ids':layers},'os_packages':1}
        inventory={'layer_digests_verified':1,'components':{'usr/local/bin/rustcache':{'sha256':'e'*64,'bytes':123}}}
        result=build_sbom(data,summary,inventory)
        self.assertEqual(result['specVersion'],'1.6')
        self.assertEqual(result['components'][0]['version'],'1:2.0-1')
        self.assertEqual(len(result['components']),2)
        self.assertEqual(result['compositions'][0]['aggregate'],'incomplete')
        with self.assertRaises(ValueError):build_sbom(data+b' ',summary,inventory)
        with self.assertRaises(ValueError):build_sbom(data,dict(summary,os_packages=2),inventory)
        with self.assertRaises(ValueError):build_sbom(data,dict(summary,image_id='sha256:'+'f'*64),inventory)
        bad=copy.deepcopy(raw);bad['Results'][0]['Packages'].append(pkg)
        with self.assertRaises(ValueError):package_components(bad,2)
        bad=copy.deepcopy(raw);bad['Results'][0]['Packages'][0]['ID']='libfoo@2.0-1'
        with self.assertRaises(ValueError):package_components(bad,1)
    def test_pinned_nondebug_inputs(self):
        from image_audit import pinned_nondebug_inputs
        builder='rust:1-bookworm@sha256:'+'a'*64
        runtime='gcr.io/distroless/cc-debian13:nonroot@sha256:'+'b'*64
        recipe=f'FROM {builder} AS build\nFROM {runtime}\nUSER 10001\n'
        self.assertEqual(pinned_nondebug_inputs(recipe),{'builder':builder,'runtime':runtime})
        self.assertEqual(original_runtime_base(recipe),'distroless-cc-debian13-nonroot')
        for bad in (recipe.replace('@sha256:'+'a'*64,''),recipe.replace('@sha256:'+'b'*64,''),recipe.replace('b'*64,'b'*63),recipe+'FROM debian:trixie-slim\n'):
            with self.assertRaises(ValueError):pinned_nondebug_inputs(bad)
    def test_distroless_experiment_recipe(self):
        recipe='FROM rust:1-bookworm AS build\nFROM gcr.io/distroless/cc-debian13:debug-nonroot\nUSER 10001\n'
        self.assertEqual(original_runtime_base(recipe),'distroless-cc-debian13-debug-nonroot')
        self.assertEqual(original_runtime_base(recipe.replace(':debug-nonroot',':nonroot')),'distroless-cc-debian13-nonroot')
        with self.assertRaises(ValueError):upgraded_recipe(recipe,'trixie')
        with self.assertRaises(ValueError):original_runtime_base(recipe+'FROM debian:trixie-slim\n')
    def test_upgrade_recipe(self):
        original='FROM rust:1-bookworm AS build\nFROM debian:bookworm-slim\nUSER 10001\n'
        patched=upgraded_recipe(original)
        self.assertIn('apt-get upgrade -y',patched)
        self.assertTrue(patched.endswith('USER 10001\n'))
        self.assertIn('FROM debian:trixie-slim\n',upgraded_recipe(original,'trixie'))
        with self.assertRaises(ValueError):upgraded_recipe(original,'unknown')
        with self.assertRaises(ValueError):upgraded_recipe('FROM unknown\n')
    def test_scan(self):
        image='sha256:'+'a'*64
        x={'SchemaVersion':2,'ArtifactType':'container_image','Metadata':{'ImageID':image,'OS':{'Family':'debian'}},
            'Results':[{'Class':'os-pkgs','Packages':[{'Name':'libc6'}]}]}
        self.assertEqual(validate_scan(x,image)['status'],'PASS')
        x['Results'][0]['Vulnerabilities']=[{'VulnerabilityID':'test','PkgName':'libc6','Severity':'HIGH'}]
        self.assertEqual(validate_scan(x,image)['status'],'REVIEW_REQUIRED')
        for change in (lambda y:y['Metadata'].update(ImageID='wrong'),lambda y:y.update(Results=[]),
                       lambda y:y['Results'][0].update(Packages=[]),lambda y:y['Metadata']['OS'].update(EOSL=True)):
            y=copy.deepcopy(x);change(y)
            with self.assertRaises(ValueError):validate_scan(y,image)
    def test_archive_config_identity(self):
        sha='a'*40;layer='sha256:'+'b'*64;image_id='sha256:'+'c'*64
        config={'rootfs':{'diff_ids':[layer]},'config':{'User':'10001','Labels':{'org.opencontainers.image.revision':sha}},
                'os':'linux','architecture':'amd64'}
        raw=json.dumps(config).encode()
        with tempfile.TemporaryDirectory() as tmp:
            path=pathlib.Path(tmp)/'image.tar'
            with tarfile.open(path,'w') as tar:
                for name,data in [('manifest.json',json.dumps([{'Config':'config.json','Layers':['layer.tar']}]).encode()),('config.json',raw)]:
                    item=tarfile.TarInfo(name);item.size=len(data);tar.addfile(item,io.BytesIO(data))
            image={'RootFS':{'Layers':[layer]},'Os':'linux','Architecture':'amd64'}
            archive=archive_identity(path,image,sha)
            self.assertEqual(archive['config_id'],'sha256:'+hashlib.sha256(raw).hexdigest())
            x={'SchemaVersion':2,'ArtifactType':'container_image','Metadata':{'ImageID':archive['config_id'],
                'DiffIDs':[layer],'ImageConfig':config,'OS':{'Family':'debian'}},
                'Results':[{'Class':'os-pkgs','Packages':[{'Name':'libc6'}]}]}
            self.assertEqual(validate_scan(x,image_id,archive)['status'],'PASS')
            x['Metadata']['DiffIDs']=['wrong']
            with self.assertRaises(ValueError):validate_scan(x,image_id,archive)
            with self.assertRaises(ValueError):archive_identity(path,image,'b'*40)
            with self.assertRaises(ValueError):archive_identity(path,image,sha,'v2')
    def test_triage_keeps_all_package_findings(self):
        rows=[{'VulnerabilityID':'CVE-test','PkgName':'a','Severity':'HIGH','FixedVersion':'2'},
              {'VulnerabilityID':'CVE-test','PkgName':'b','Severity':'CRITICAL'},
              {'VulnerabilityID':'CVE-other','PkgName':'a','Severity':'LOW'}]
        raw={'Results':[{'Class':'os-pkgs','Vulnerabilities':rows}]}
        t=triage_findings(raw)
        self.assertEqual((t['unique_advisories'],t['package_findings'],t['fix_available'],t['no_fix_reported']),(2,3,1,2))
        self.assertEqual(t['advisories'][1]['severity'],'CRITICAL')
        self.assertEqual(t['advisories'][1]['package_findings'],2)
        self.assertEqual(t,triage_findings({'Results':[{'Class':'os-pkgs','Vulnerabilities':list(reversed(rows))}]}))
    def test_retain_exact_archive(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp);source=root/'image.tar'
            source.write_bytes(b'\x00payload\xff'*4096)
            target=root/'audited-image.tar.gz';expected=digest(source)
            desc=retain_archive(source,target,expected)
            summary={'retained_archive':desc,'image_archive_sha256':expected}
            self.assertEqual(verify_retained_archive(root,summary),target)
            with self.assertRaises(ValueError):retain_archive(source,target,expected)
            self.assertEqual(verify_retained_archive(root,summary),target)
            bad=copy.deepcopy(summary);bad['retained_archive']['name']='../image.tar'
            with self.assertRaises(ValueError):verify_retained_archive(root,bad)
            bad=copy.deepcopy(summary);bad['image_archive_sha256']='a'*64
            with self.assertRaises(ValueError):verify_retained_archive(root,bad)
            target.write_bytes(target.read_bytes()+b'bad')
            with self.assertRaises(ValueError):verify_retained_archive(root,summary)
            target.unlink()
            with self.assertRaises(ValueError):retain_archive(source,target,'a'*64)
            self.assertFalse(target.exists())
            self.assertFalse(target.with_name(target.name+'.tmp').exists())
    def test_database_freshness(self):
        now=datetime.datetime(2026,12,10,tzinfo=datetime.timezone.utc)
        self.assertEqual(validate_db({'UpdatedAt':now.isoformat()},now),0)
        with self.assertRaises(ValueError):validate_db({'UpdatedAt':'2026-12-01T00:00:00Z'},now)
if __name__=='__main__':unittest.main()

"""Correlate exact image ELF observations with scanner package file inventory.

An unobserved package is NOT a VEX not_affected determination.
All findings remain pending independent security review.
"""
import collections,hashlib,json,pathlib,re
def require(ok,msg):
    if not ok:raise ValueError(msg)
def canonical_path(path):
    require(isinstance(path,str) and path.startswith('/') and
            str(pathlib.PurePosixPath(path))==path and '..' not in pathlib.PurePosixPath(path).parts
            and '\x00' not in path and '\\' not in path,'invalid absolute inventory path')
    return path
def review(scan_bytes,summary,elf,observation,mixed_bytes):
    require(hashlib.sha256(scan_bytes).hexdigest()==summary['scan_sha256'],'scan hash mismatch')
    require(hashlib.sha256(mixed_bytes).hexdigest()==observation['mixed_sha256'],'mixed hash mismatch')
    for key,expected in (('candidate_sha',summary['candidate_sha']),('image_id',summary['image_id']),
                         ('archive_sha256',summary['image_archive_sha256']),('scan_sha256',summary['scan_sha256'])):
        require(observation[key]==expected,'observation '+key+' mismatch')
    require(observation['complete'] is True and observation['release_authorized'] is False,'invalid observation status')
    mixed=json.loads(mixed_bytes)
    require(mixed['complete'] is True and mixed['sha']==summary['candidate_sha'] and
            mixed['image_id']==summary['image_id'] and mixed['image_revision']==summary['candidate_sha'],'mixed identity')
    require(observation['operations']==mixed['operations'] and observation['verified_records']==mixed['verified_records'],'mixed counters')
    samples=observation['samples'];phases=['initial']+[f'workload-{i+1}' for i in range(len(mixed['periodic_memory']))]+['before-kill','after-restart']
    require(len(phases)>=5 and [s['phase'] for s in samples]==phases,'phase mismatch')
    paths=collections.defaultdict(set)
    for sample in samples:
        seen=set()
        for row in sample['executable_mappings']:
            path=canonical_path(row['path'])
            require(path not in seen and path[1:] in elf and elf[path[1:]]==row['sha256'],'invalid observed ELF')
            seen.add(path);paths[path].add(sample['phase'])
        require('/usr/local/bin/rustcache' in seen,'missing observed executable')
    require(sorted(paths)==observation['observed_paths'],'observed path summary mismatch')
    raw=json.loads(scan_bytes);require(raw['Metadata']['ImageID']==summary['image_id'],'scanner image mismatch')
    owners=collections.defaultdict(set);packages={};vulnerabilities=[]
    for row in raw['Results']:
        if row.get('Class')!='os-pkgs':continue
        for p in row['Packages']:
            key=p['ID']
            require(key not in packages and isinstance(key,str) and key.startswith(p['Name']+'@'),'invalid or duplicate package ID')
            packages[key]=p['Name']
            listed=p.get('InstalledFiles')
            require(isinstance(listed,list),'missing installed file inventory')
            for path in listed:owners[canonical_path(path)].add(key)
        vulnerabilities.extend(row.get('Vulnerabilities') or [])
    require(len(packages)==summary['os_packages'] and len(vulnerabilities)==summary['findings'],'scan count mismatch')
    observed_by_package=collections.defaultdict(list);mapped=[]
    for path,at in sorted(paths.items()):
        keys=sorted(owners.get(path,()))
        for k in keys:observed_by_package[k].append(path)
        mapped.append({'path':path,'sha256':elf[path[1:]],'phases':[p for p in phases if p in at],
                       'scanner_package_ids':keys,'ownership':'SCANNER_FILE_LIST' if keys else 'NOT_MAPPED'})
    findings=[];seen=set()
    for v in vulnerabilities:
        key=v['PkgID'];advisory=v['VulnerabilityID']
        require(packages.get(key)==v['PkgName'] and key==v['PkgName']+'@'+v['InstalledVersion'],'advisory package identity mismatch')
        ident=(key,advisory);require(ident not in seen,'duplicate advisory/package pair');seen.add(ident)
        observed=observed_by_package.get(key,[])
        findings.append({'advisory':advisory,'package_id':key,'severity':v['Severity'],
                         'fixed_version':v.get('FixedVersion') or None,'observed_files':sorted(observed),
                         'observation':'PACKAGE_FILE_OBSERVED' if observed else 'NO_PACKAGE_FILE_OBSERVED',
                         'review':'PENDING'})
    findings.sort(key=lambda x:(x['package_id'],x['advisory']))
    return {'candidate_sha':summary['candidate_sha'],'image_id':summary['image_id'],
            'scan_sha256':summary['scan_sha256'],'mixed_sha256':observation['mixed_sha256'],
            'observation_source_sha':observation['observation_source_sha'],
            'observations':mapped,'findings':findings,
            'counts':dict(collections.Counter(x['observation'] for x in findings)),
            'security_status':summary['status'],'release_authorized':False,
            'scope':'finite executable-mapping samples correlated with scanner file lists; no symbol-level reachability, exploitability or VEX assertion'}

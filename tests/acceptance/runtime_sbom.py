"""Scoped CycloneDX 1.6 inventory of an already validated V2 runtime archive.

Only scanner-reported Debian packages and archive-verified runtime binaries.
No inferred compiled Rust dependency graph, completeness or signature claim.
"""
import hashlib,json,re
from urllib.parse import unquote,parse_qs

def require(ok,message):
    if not ok:raise ValueError(message)

def sha256(value):
    require(isinstance(value,str) and re.fullmatch('[0-9a-f]{64}',value) is not None,'invalid digest')
    return value

def property_(name,value):
    return {'name':'rustcache:'+name,'value':str(value)}

def package_components(raw,expected_count):
    rows={}
    for result in raw['Results']:
        if result.get('Class')!='os-pkgs':continue
        for pkg in result['Packages']:
            name=pkg['Name'];arch=pkg['Arch'];purl=pkg['Identifier']['PURL']
            require(isinstance(name,str) and bool(name) and isinstance(arch,str) and bool(arch),'invalid package identity')
            require(isinstance(purl,str) and purl.startswith('pkg:deb/debian/') and '?' in purl,'invalid Debian PURL')
            path,query=purl.split('?',1)
            package,version=path.removeprefix('pkg:deb/debian/').rsplit('@',1)
            qualifiers=parse_qs(query,strict_parsing=True)
            require(unquote(package)==name and qualifiers.get('arch')==[arch],'package PURL mismatch')
            version=unquote(version)
            epoch=qualifiers.get('epoch',[])
            require(len(epoch)<=1 and (not epoch or epoch[0].isdigit()),'invalid package epoch')
            if epoch:version=epoch[0]+':'+version
            require(bool(version) and pkg['ID']==name+'@'+version,'package version mismatch')
            require(purl not in rows,'duplicate package PURL')
            rows[purl]={'type':'library','bom-ref':purl,'name':name,'version':version,'purl':purl,
                        'properties':[property_('inventory-source','trivy-os-pkgs'),property_('architecture',arch)]}
    require(len(rows)==expected_count and bool(rows),'OS inventory count mismatch')
    return [rows[k] for k in sorted(rows)]

def build_sbom(raw_bytes,summary,inventory):
    require(hashlib.sha256(raw_bytes).hexdigest()==sha256(summary['scan_sha256']),'scan digest mismatch')
    raw=json.loads(raw_bytes)
    image_id=summary['image_id']
    require(isinstance(image_id,str) and image_id.startswith('sha256:'),'invalid image ID')
    sha256(image_id.removeprefix('sha256:'))
    require(raw['Metadata']['ImageID']==image_id,'SBOM image mismatch')
    require(raw['Metadata']['DiffIDs']==summary['archive_identity']['diff_ids'],'SBOM layer mismatch')
    require(inventory['layer_digests_verified']==len(summary['archive_identity']['diff_ids']),'incomplete layer verification')
    sha=summary['candidate_sha']
    require(isinstance(sha,str) and re.fullmatch('[0-9a-f]{40}',sha) is not None,'invalid candidate SHA')
    components=package_components(raw,summary['os_packages'])
    for path in ('usr/local/bin/rustcache','busybox/busybox'):
        if path not in inventory['components']:
            require(path!='usr/local/bin/rustcache','missing RustCache executable')
            continue
        row=inventory['components'][path]
        component={'type':'file','bom-ref':'file:'+path,'name':path,
                   'hashes':[{'alg':'SHA-256','content':sha256(row['sha256'])}],
                   'properties':[property_('inventory-source','verified-image-layer'),property_('size-bytes',row['bytes'])]}
        if 'embedded_version' in row:component['version']=row['embedded_version']
        components.append(component)
    root='image:'+image_id
    props=[property_('candidate-sha',sha),property_('image-config-id',image_id),
           property_('scan-sha256',summary['scan_sha256']),property_('archive-sha256',sha256(summary['image_archive_sha256'])),
           property_('coverage','scanner OS packages and selected archive binaries only'),
           property_('compiled-rust-dependencies','NOT_VERIFIED'),property_('upstream-signature','PENDING')]
    if inventory.get('cargo_build_inventory') is not None:
        build=inventory['cargo_build_inventory']
        require(build['binary_sha256']==inventory['components']['usr/local/bin/rustcache']['sha256'],'Cargo executable binding')
        require(build['lock_sha256']==summary['lock_sha256'],'Cargo lock binding')
        props.extend([property_('cargo-build-observation','BUILD_OBSERVED'),
                      property_('cargo-build-package-count',build['unique_packages']),
                      property_('cargo-build-evidence-sha256',hashlib.sha256(json.dumps(build,sort_keys=True,allow_nan=False).encode()).hexdigest())])
    for key,value in sorted(summary.get('pinned_base_images',{}).items()):
        props.append(property_('base-'+key,value))
    return {'bomFormat':'CycloneDX','specVersion':'1.6','version':1,
            'metadata':{'component':{'type':'container','bom-ref':root,'name':'RustCache V2','version':sha,'properties':props}},
            'components':components,'compositions':[{'aggregate':'incomplete','assemblies':[root]}]}

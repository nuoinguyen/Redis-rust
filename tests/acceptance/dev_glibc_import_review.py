"""Read-only review of retained exact-binary glibc import evidence.
No execution of vulnerable functions; no automatic VEX or release approval.
"""
import argparse,hashlib,json,pathlib,re,subprocess
SHA="b6cb0db9db7bf1622a94dfa1a2cd92a033d0b23c"
IMAGE="sha256:d3b7d029ac5b5197e14b3cf174fb37261d7273718afdacf8ac1476cf05287cde"
SERVER="1e5af7b5b8b04f2bfc89ab8cad9897e5492a7684cf8f84b03130326a01817a90"
REGISTER="0dd9bb4948cb9730b0552f8f3ad96a44a4246bd1f754568d29195e5d9783f20d"
ARCHIVE="2ba12a88bd00d678256489e52b2b3d529dc9e3d8ab3859a05feb4cc510254416"
SCAN="15c4a31e065bae2d085afa2b95ae3744550673c077f03db1f3161a11bbd7a933"
PATTERNS={
 'glob':r'(?:glob(?:64)?|globfree(?:64)?)',
 'regex':r'(?:regcomp|regexec|regfree|regerror|re_compile_pattern|re_search(?:_2)?|re_match(?:_2)?|re_set_syntax|re_compile_fastmap|re_set_registers)',
 'message catalog':r'(?:catopen|catgets|catclose)',
 'locale/character conversion':r'(?:setlocale|newlocale|duplocale|uselocale|freelocale|localeconv|nl_langinfo(?:_l)?|iconv(?:_open|_close)?|wcrtomb|wcsrtombs|mbrtowc|mbsrtowcs|wctomb|wcstombs|mbtowc|mbstowcs)',
 'DNS resolver':r'(?:getaddrinfo|getaddrinfo_a|getnameinfo|freeaddrinfo|gethostbyname(?:2|_r|2_r)?|gethostbyaddr(?:_r)?|res_(?:query|search|send|init|nquery|nsearch|nsend|ninit|nclose|querydomain|nquerydomain)|dn_expand)'
}
LOADER=r'(?:dlopen|dlmopen|dlsym|dlvsym|dlclose|execve|execveat|execv|execvp|execvpe|posix_spawn|posix_spawnp|system|popen)'
def require(ok,msg):
    if not ok:raise ValueError(msg)
def digest(p):return hashlib.sha256(p.read_bytes()).hexdigest()
def locate(root,name):
    rows=list(root.rglob(name));require(len(rows)==1 and rows[0].is_file(),'missing/duplicate '+name);return rows[0]
def normalized(name):
    return re.sub(r'^(?:__GI_|__libc_|__)+','',name.split('@',1)[0])
def select(names,pattern):
    return sorted(n for n in names if re.fullmatch(pattern,normalized(n)))
def main():
    p=argparse.ArgumentParser(description=__doc__)
    for n in ('artifact','candidate','output'):p.add_argument('--'+n,type=pathlib.Path,required=True)
    a=p.parse_args()
    require(subprocess.check_output(['git','-C',str(a.candidate),'rev-parse','HEAD'],text=True).strip()==SHA,'candidate source')
    report_path=locate(a.artifact,'security-linkage-review.json')
    r=json.loads(report_path.read_bytes())
    for k,v in {'candidate_sha':SHA,'image_id':IMAGE,'server_sha256':SERVER,'archive_sha256':ARCHIVE,'scan_sha256':SCAN,'register_sha256':REGISTER,'finding_count':25,'security_approval':'PENDING','release_authorized':False,'server_has_full_symtab':True}.items():
        require(r[k]==v,'linkage identity '+k)
    reg=locate(a.artifact,'dev-advisory-register.json');require(digest(reg)==REGISTER,'register identity')
    symbols=locate(a.artifact,'server-symbols.txt');dynamic=locate(a.artifact,'server-dynamic.txt')
    raw=symbols.read_text()
    require("Symbol table '.dynsym'" in raw and "Symbol table '.symtab'" in raw,'required symbol tables')
    undefined=set();defined=set()
    for line in raw.splitlines():
        fields=line.split()
        if len(fields)<8 or not re.fullmatch(r'\d+:',fields[0]):continue
        name=fields[7]
        (undefined if fields[6]=='UND' else defined).add(name)
    require(len(undefined)>0 and len(defined)>0,'empty symbol evidence')
    needed=re.findall(r'\(NEEDED\).*?Shared library: \[([^\]]+)\]',dynamic.read_text())
    require('libc.so.6' in needed,'missing expected libc dependency')
    index=json.loads((pathlib.Path(__file__).resolve().parents[2]/'docs/reviews/DEV-TTL-EVIDENCE-INDEX.json').read_bytes())
    require(index['candidate_sha']==SHA and index['server_sha256']==SERVER and index['register_sha256']==REGISTER,'evidence index identity')
    findings=[x for x in index['findings'] if x['package']=='libc6' and x['component'] in PATTERNS]
    require(len(findings)==7,'expected seven open findings')
    sources=[]
    for name in ('crates/rustcache-config/src/lib.rs','crates/rustcache-server/src/main.rs','crates/rustcache-network/src/lib.rs'):
        data=subprocess.check_output(['git','-C',str(a.candidate),'show','HEAD:'+name],text=True)
        for i,line in enumerate(data.splitlines(),1):
            if re.search(r'SocketAddr|TcpListener::bind|lookup_host|ToSocketAddrs|getaddrinfo|TcpStream::connect',line):
                sources.append({'file':name,'line':i,'text':line.strip()[:500]})
    require(any('let addr:std::net::SocketAddr=' in x['text'] for x in sources),'numeric config address contract')
    rows=[]
    for f in findings:
        component=f['component'];pattern=PATTERNS[component]
        imports=select(undefined,pattern);local=select(defined,pattern)
        rows.append({'advisory':f['advisory'],'component':component,'undefined_symbol_matches':imports,'defined_symbol_matches':local,
            'observation':'DIRECT_SYMBOL_PRESENT_REVIEW_CALLERS' if imports or local else 'NO_MATCHING_DIRECT_SYMBOL_OBSERVED',
            'disposition':'PENDING','limitation':'No direct match does not prove absence of transitive, internal, aliased or runtime-loaded glibc paths.'})
    result={'candidate_sha':SHA,'image_id':IMAGE,'server_sha256':SERVER,'register_sha256':REGISTER,'producer_run':49221289261,'producer_artifact':16721291239,'symbol_dump_sha256':digest(symbols),'dynamic_dump_sha256':digest(dynamic),'linkage_report_sha256':digest(report_path),
        'needed':needed,'undefined_symbol_count':len(undefined),'defined_symbol_count':len(defined),'loader_or_process_imports':select(undefined,LOADER),'source_network_address_observations':sources,'findings':rows,
        'security_approval':'PENDING','release_authorized':False,'scope':'Exact retained symbol and tracked source observations only; no independent nonreachability conclusion.'}
    with a.output.open('x') as out:json.dump(result,out,indent=2,allow_nan=False);out.write('\n')
    print(json.dumps(result,indent=2),flush=True)
if __name__=='__main__':main()

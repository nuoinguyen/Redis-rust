"""Compare existing V2 creation settings, without changing the engine or durability."""
import argparse,hashlib,json,os,pathlib,platform,statistics,tempfile
from dev_mset_contention import trial,require,PAYLOAD,READERS
SHA="754589f2fbfd4bdb882d74db86a935874c4fae81"
CHUNKS=(60,120,240)
WRITES=300
def main():
    p=argparse.ArgumentParser()
    p.add_argument("--binary",type=pathlib.Path,required=True)
    p.add_argument("--output",type=pathlib.Path,required=True)
    a=p.parse_args()
    binary=a.binary.resolve(strict=True)
    report={"scope":"shared CI creation-setting comparison; not NVMe qualification",
            "candidate_sha":SHA,"binary_sha256":hashlib.sha256(binary.read_bytes()).hexdigest(),
            "host":platform.platform(),"cpu_count":os.cpu_count(),"payload_bytes_per_mset":2*PAYLOAD,
            "writes_per_trial":WRITES,"readers":READERS,"complete":False,"trials":[]}
    def save():a.output.write_text(json.dumps(report,indent=2,allow_nan=False)+"\n")
    save()
    with tempfile.TemporaryDirectory(prefix="rc-v2-chunks-") as td:
        root=pathlib.Path(td)
        for i in range(3):
            order=CHUNKS[i:]+CHUNKS[:i]
            for chunk in order:
                result=trial(binary,"v2",root/f"chunk-{chunk}-{i}",WRITES,chunk)
                row={"chunk_kib":chunk,"repeat":i,**result}
                report["trials"].append(row);save()
                print(json.dumps(row,allow_nan=False),flush=True)
    summary={}
    for chunk in CHUNKS:
        rows=[r for r in report["trials"] if r["chunk_kib"]==chunk]
        require(len(rows)==3,"incomplete matrix")
        med=lambda f:statistics.median(f(r) for r in rows)
        summary[str(chunk)]={"median_write_ops_per_sec":med(lambda r:r["write_ops_per_sec"]),
            "median_write_p99_ms":med(lambda r:r["writes"]["p99_ms"]),
            "median_read_p99_ms":med(lambda r:r["reads"]["p99_ms"]),
            "median_mean_commit_ms":med(lambda r:r["mean_commit_ms"]),
            "median_mean_writer_wait_ms":med(lambda r:r["mean_writer_wait_ms"]),
            "median_process_write_bytes":med(lambda r:r["telemetry_delta"]["write_bytes"]),
            "median_allocated_bytes":med(lambda r:r["allocated_bytes_after_reopen"]),
            "median_apparent_bytes":med(lambda r:r["apparent_bytes_after_reopen"])}
    report["summary"]=summary;report["complete"]=True;save()
    print(json.dumps(summary,indent=2,allow_nan=False),flush=True)
if __name__=="__main__":main()

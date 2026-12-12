from support import *
from integration.suite import run,quota_test,eviction_test,metrics_test,physical_guard_test,lfu_test,disk_reserve_test,metadata_and_batch_read_test,conditional_metadata_write_test,expiry_mutation_test
from concurrency.suite import concurrent_snapshot_test,group_commit_test,conditional_write_race_test
from recovery.suite import maintenance_test
from security.suite import pressure_and_frame_test,active_request_budget_test,authentication_config_test,connection_admission_test

if __name__=='__main__':
    with tempfile.TemporaryDirectory() as temp:
        for mode in ('disk','hybrid'):run(pathlib.Path(temp)/f'{mode}.redb',mode)
        quota_test(pathlib.Path(temp)/'quota.redb')
        group_commit_test(pathlib.Path(temp)/'group.redb')
        group_commit_test(pathlib.Path(temp)/'group-adaptive.redb','adaptive')
        eviction_test(pathlib.Path(temp)/'eviction.redb')
        lfu_test(pathlib.Path(temp)/'lfu.redb')
        metrics_test(pathlib.Path(temp)/'metrics.redb')
        maintenance_test(pathlib.Path(temp)/'maintenance.redb')
        concurrent_snapshot_test(pathlib.Path(temp)/'snapshot.redb')
        physical_guard_test(pathlib.Path(temp)/'physical.redb')
        disk_reserve_test(pathlib.Path(temp)/'reserve.redb')
        metadata_and_batch_read_test(pathlib.Path(temp)/'batch-read.redb')
        conditional_metadata_write_test(pathlib.Path(temp)/'conditional.redb')
        expiry_mutation_test(pathlib.Path(temp)/'expiry-mutation.redb')
        conditional_write_race_test(pathlib.Path(temp)/'conditional-race.redb')
        pressure_and_frame_test(pathlib.Path(temp))
        active_request_budget_test(pathlib.Path(temp)/'active-budget.redb')
        authentication_config_test(pathlib.Path(temp))
        connection_admission_test(pathlib.Path(temp)/'connection-admission.redb')
        p,port=start(pathlib.Path(temp)/'shutdown.redb','disk')
        try:
            with Client(port) as c:
                assert c.cmd('AUTH','test-only')==b'OK'
                assert c.cmd('SET','durable','yes')==b'OK'
            p.terminate(); assert p.wait(timeout=15)==0
        finally:
            if p.poll() is None:p.kill();p.wait()
        p,port=start(pathlib.Path(temp)/'shutdown.redb','disk')
        try:
            with Client(port) as c:
                assert c.cmd('AUTH','test-only')==b'OK'
                assert c.cmd('GET','durable')==b'yes'
        finally:p.kill();p.wait()
        print('SIGTERM restart: PASS')


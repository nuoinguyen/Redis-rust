import copy,pathlib,tempfile,unittest
from runtime_local_session import *
from test_runtime_local_analysis import write as dataset_fixture

class Tests(unittest.TestCase):
    def test_dataset_classification(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            dataset_fixture(root/'a',['L0','L1','L2'])
            result=analyze(root/'a')
            self.assertEqual(classify_dataset(result,0,'L2'),'PASS_CONTENT')
            for code,level in ((2,'L2'),(0,'L1'),(1,'L2')):
                with self.assertRaises(ValueError):classify_dataset(result,code,level)
            dataset_fixture(root/'b',['L0','L1'],True)
            self.assertEqual(classify_dataset(analyze(root/'b'),2,'L1'),'BLOCKED_RESOURCE')
            with self.assertRaises(ValueError):classify_dataset(analyze(root/'b'),0,'L1')
    def test_stop_and_optional(self):
        for mode in ('FAIL','BLOCKED_RESOURCE','INTERRUPTED','PASS_CONTENT'):
            calls=[];history=[]
            stages=[dict(name=k,status='NOT_REQUESTED' if k=='native' else 'NOT_RUN') for k in STAGES]
            def execute(k):
                calls.append(k)
                if k=='stability':
                    if mode=='FAIL':raise ValueError('bad raw')
                    if mode=='INTERRUPTED':raise KeyboardInterrupt
                    return {'status':mode}
                return {'status':'PASS_CONTENT'}
            run_stages(stages,execute,lambda x:history.append(copy.deepcopy(x)))
            self.assertEqual(stages[0]['status'],'PASS_CONTENT')
            self.assertEqual(stages[1]['status'],mode)
            self.assertEqual(stages[2]['status'],'NOT_REQUESTED')
            self.assertEqual(calls,['dataset','stability']+(['security_register'] if mode=='PASS_CONTENT' else []))
            self.assertEqual(stages[3]['status'],'PASS_CONTENT' if mode=='PASS_CONTENT' else 'NOT_RUN')
            self.assertEqual(history[0][0]['status'],'NOT_RUN')
    def test_atomic_report_and_path_guard(self):
        with tempfile.TemporaryDirectory() as tmp:
            root=pathlib.Path(tmp)
            file=root/'session.json'
            publish(file,{'status':'RUNNING'});publish(file,{'status':'FAIL'})
            self.assertEqual(report_snapshot(file)[0],{'status':'FAIL'})
            with self.assertRaises(ValueError):disjoint(root,root/'child')
            with self.assertRaises(ValueError):disjoint(root/'child',root)
            disjoint(root/'a',root/'b')

if __name__=='__main__':unittest.main()

import importlib.util,pathlib,sys,os,tempfile,threading,time,unittest,json
ROOT=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
spec=importlib.util.spec_from_file_location('web_maintenance',ROOT/'tools/maintenance_service.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
@unittest.skipUnless(os.name=='posix','Unix maintenance service tests run on Linux')
class MaintenanceServiceTests(unittest.TestCase):
 def test_jobs_are_serial_idempotent_and_never_persist_passphrases(self):
  with tempfile.TemporaryDirectory()as td:
   gate=threading.Event();calls=[]
   def runner(r):calls.append(r['action']);gate.wait(3);raise ValueError('failed with '+r['passphrase'])
   manager=m.Manager(td,runner);req={'action':'backup','requestId':'a'*32,'passphrase':'this-test-passphrase'}
   first=manager.start(req);self.assertEqual(manager.start(req)['id'],first['id'])
   with self.assertRaisesRegex(ValueError,'Another maintenance'):manager.start({'action':'check','requestId':'b'*32})
   gate.set();manager.worker.join(5);self.assertEqual(calls,['backup'])
   saved=(pathlib.Path(td)/'state.json').read_text();self.assertNotIn(req['passphrase'],saved);self.assertNotIn('passphrase"',saved);self.assertEqual(manager.jobs[-1]['status'],'failed');self.assertIn('[redacted]',manager.jobs[-1]['error'])
 def test_confirmation_and_verified_release_are_required(self):
  with tempfile.TemporaryDirectory()as td:
   manager=m.Manager(td,lambda r:{})
   with self.assertRaisesRegex(ValueError,'Confirm'):manager.start({'action':'install','tag':'v1.0.1','requestId':'a'*32})
   with self.assertRaisesRegex(ValueError,'Check and verify'):manager.start({'action':'install','tag':'v1.0.1','requestId':'a'*32,'confirmed':True})
   with self.assertRaises(ValueError):manager.file('../config.json')
 def test_restart_does_not_repeat_an_interrupted_operation(self):
  with tempfile.TemporaryDirectory()as td:
   p=pathlib.Path(td)/'state.json';p.write_text(json.dumps({'jobs':[{'id':'a'*32,'action':'install','status':'running'}]}))
   manager=m.Manager(td,lambda r:self.fail('must not repeat'));self.assertEqual(manager.jobs[0]['status'],'failed');self.assertIsNone(manager.worker)
if __name__=='__main__':unittest.main()

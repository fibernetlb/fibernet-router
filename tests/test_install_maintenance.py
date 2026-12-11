import importlib.util,pathlib,tempfile,unittest
ROOT=pathlib.Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('maintenance',ROOT/'tools/install_maintenance.py');m=importlib.util.module_from_spec(spec);spec.loader.exec_module(m)
class InstallMaintenanceTests(unittest.TestCase):
 def test_file_install_preserves_router_and_rolls_back_write_failure(self):
  with tempfile.TemporaryDirectory()as td:
   base=pathlib.Path(td);payload=base/'payload';payload.mkdir();prefix=base/'root';prefix.mkdir()
   for name in m.ALLOWED:(payload/name).write_bytes(('new-'+name).encode())
   existing=prefix/'usr/local/sbin/fibernet-update';existing.parent.mkdir(parents=True);existing.write_bytes(b'original command')
   router=prefix/'usr/local/sbin/natdeck';router.write_bytes(b'original router')
   config=prefix/'var/lib/natdeck/config.json';config.parent.mkdir(parents=True);config.write_bytes(b'original settings')
   calls=[]
   def failing(path,data,mode):
    calls.append(path);m.write(path,data,mode)
    if len(calls)==4:raise OSError('injected post-write failure')
   with self.assertRaises(OSError):m.deploy(payload,base/'rollback',prefix,writer=failing)
   self.assertEqual(existing.read_bytes(),b'original command')
   self.assertFalse((prefix/'usr/local/lib/fibernet-router/common.py').exists())
   m.deploy(payload,base/'success',prefix)
   self.assertEqual(existing.read_bytes(),b'new-fibernet-update')
   self.assertEqual(router.read_bytes(),b'original router');self.assertEqual(config.read_bytes(),b'original settings')
 def test_refuses_symlink_destination(self):
  with tempfile.TemporaryDirectory()as td:
   base=pathlib.Path(td);payload=base/'payload';payload.mkdir();prefix=base/'root';prefix.mkdir();outside=base/'outside';outside.mkdir()
   (prefix/'usr').symlink_to(outside,target_is_directory=True)
   for name in m.ALLOWED:(payload/name).write_bytes(b'new')
   with self.assertRaises(ValueError):m.deploy(payload,base/'backup',prefix)
   self.assertEqual(list(outside.iterdir()),[])
if __name__=='__main__':unittest.main()

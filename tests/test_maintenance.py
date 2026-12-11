import base64, importlib.util, json, pathlib, shutil, subprocess, sys, tempfile, unittest
from unittest.mock import patch

ROOT=pathlib.Path(__file__).resolve().parents[1];sys.path.insert(0,str(ROOT/'tools'))
import common,update
spec_setup=importlib.util.spec_from_file_location('setup_tools',ROOT/'tools/setup.py');setup=importlib.util.module_from_spec(spec_setup);spec_setup.loader.exec_module(setup)
spec=importlib.util.spec_from_file_location('config_tools',ROOT/'tools/config.py');config=importlib.util.module_from_spec(spec);spec.loader.exec_module(config)

class MaintenanceTests(unittest.TestCase):
    def test_format_two_release_requires_new_maintenance_support(self):
        document={'product':'fibernet-router','format':1,'version':'1.0.1','ubuntu':'24.04','configSchema':1,'minimumUpdater':2,'assets':{'linux-amd64':{'filename':'router','sha256':'a'*64,'size':10}}}
        self.assertEqual(update.validate_manifest(document,'v1.0.1')['filename'],'router')
        document['minimumUpdater']=3
        with self.assertRaisesRegex(ValueError,'maintenance support'):update.validate_manifest(document,'v1.0.1')
    def test_restore_accepts_an_empty_plan_returned_as_json_null(self):
        with tempfile.TemporaryDirectory()as td:
            root=pathlib.Path(td);(root/'config.json').write_text('{}');calls=[]
            class FakeAPI:
                revision='test-revision'
                def call(self,name,*args):calls.append(name);return {'steps':None}if name=='plan'else {}
            with patch.multiple(config,STATE=root/'state',ADMIN=root/'admin',API=FakeAPI,staged=lambda _:root):
                result=config.apply_stage('test-stage')
            self.assertEqual(result['steps'],0);self.assertTrue(result['provisional'])
            self.assertEqual(calls,['config','plan','apply'])

    def test_dashboard_starts_even_if_routing_restore_or_tuning_fails(self):
        commands=[]
        def runner(*args,**kwargs):
            commands.append(args)
            if args[:2]==('systemctl','start')and args[-1]in ['natdeck-restore','natdeck-tuning']:raise RuntimeError('test service failure')
        errors=setup.start_router_services(runner)
        self.assertEqual(len(errors),2)
        self.assertEqual(commands[-1],('systemctl','start','natdeck'))
        commands.clear()
        def enable_timeout(*args,**kwargs):
            commands.append(args)
            if args[:2]==('systemctl','enable'):
                self.assertEqual(kwargs['timeout'],120);raise RuntimeError('enable timeout')
        self.assertEqual(len(setup.start_router_services(enable_timeout)),1)
        self.assertEqual(commands[-1],('systemctl','start','natdeck'))

    def test_management_netplan_replaces_old_nic_address_without_removing_other_cards(self):
        import yaml
        with tempfile.TemporaryDirectory()as td:
            root=pathlib.Path(td);netplan=root/'netplan';netplan.mkdir()
            old={'network':{'version':2,'ethernets':{'eth0':{'addresses':['198.51.100.10/24'],'routes':[{'to':'default','via':'198.51.100.1'}]},'eth1':{'dhcp4':True}}}}
            (netplan/'50-installer.yaml').write_text(yaml.safe_dump(old))
            new={'network':{'version':2,'ethernets':{'eth0':{'addresses':['192.0.2.10/24'],'dhcp4':False}}}}
            setup.management_netplan('eth0',new,root/'backup',netplan)
            retained=yaml.safe_load((netplan/'50-installer.yaml').read_text())
            self.assertNotIn('eth0',retained['network']['ethernets']);self.assertTrue(retained['network']['ethernets']['eth1']['dhcp4'])
            self.assertEqual(yaml.safe_load((root/'backup/50-installer.yaml').read_text()),old)
            self.assertEqual(json.loads((netplan/'99-fibernet-management.yaml').read_text()),new)
    def test_authenticated_backup_round_trip_and_tampering(self):
        doc={'product':'fibernet-router','format':1,'files':{'config.json':base64.b64encode(b'{"test":"private data"}').decode()}}
        encrypted=config.encrypt(doc,'test-passphrase-only')
        self.assertNotIn(b'private data',encrypted);self.assertEqual(config.decrypt(encrypted,'test-passphrase-only'),doc)
        with self.assertRaises(ValueError):config.decrypt(encrypted,'incorrect-password')
        changed=bytearray(encrypted);changed[-1]^=1
        with self.assertRaises(ValueError):config.decrypt(bytes(changed),'test-passphrase-only')
        with self.assertRaises(ValueError):config.encrypt(doc,'short')

    def test_restore_preserves_new_management_and_disables_scripts(self):
        with tempfile.TemporaryDirectory()as td:
            root=pathlib.Path(td);state=root/'state';state.mkdir();admin=root/'admin'
            (state/'config.json').write_text(json.dumps({'managementAddress':{'cidr':'192.0.2.10/24','interface':'new0'},'routerDefaultRoute':{'gateway':'192.0.2.1','interface':'new0','metric':100}}))
            old={'managementAddress':{'cidr':'198.51.100.10/24','interface':'old0'},'interfaces':[{'name':'old0'}], 'vlans':[{'parent':'old0','name':'old0.20'}]}
            files={'config.json':old,'netwatch.json':[{'id':'test','target':'198.51.100.1','disabled':False,'upScript':'echo test'}]}
            doc={'product':'fibernet-router','format':1,'files':{k:base64.b64encode(json.dumps(v).encode()).decode()for k,v in files.items()}}
            backup=root/'test.fnbak';backup.write_bytes(config.encrypt(doc,'test-passphrase-only'))
            result=config.stage(backup,'test-passphrase-only',{'old0':'new0'},admin,state)
            stage=pathlib.Path(result['directory']);value=json.loads((stage/'config.json').read_text())
            self.assertEqual(value['managementAddress']['cidr'],'192.0.2.10/24');self.assertEqual(value['interfaces'][0]['name'],'new0')
            self.assertEqual(value['vlans'][0],{'parent':'new0','name':'old0.20'})
            self.assertTrue(json.loads((stage/'netwatch.json').read_text())[0]['disabled'])
            self.assertFalse(result['activated'])

    def test_signed_manifest_and_tag_validation(self):
        with tempfile.TemporaryDirectory()as td:
            td=pathlib.Path(td);key=td/'private.pem';pub=td/'public.pem';manifest=td/'manifest.json';sig=td/'manifest.sig'
            subprocess.run(['openssl','genpkey','-algorithm','ED25519','-out',str(key)],check=True,capture_output=True)
            subprocess.run(['openssl','pkey','-in',str(key),'-pubout','-out',str(pub)],check=True,capture_output=True)
            doc={'product':'fibernet-router','format':1,'version':'1.0.1','ubuntu':'24.04','configSchema':1,'assets':{'linux-amd64':{'filename':'router.bin','sha256':'a'*64,'size':100}}}
            manifest.write_text(json.dumps(doc));subprocess.run(['openssl','pkeyutl','-sign','-inkey',str(key),'-rawin','-in',str(manifest),'-out',str(sig)],check=True,capture_output=True)
            update.verify_signature(manifest,sig,pub);self.assertEqual(update.validate_manifest(doc,'v1.0.1')['filename'],'router.bin')
            with self.assertRaises(ValueError):update.validate_manifest(doc,'v1.0.0')
            manifest.write_text(json.dumps({**doc,'version':'9.0.0'}))
            with self.assertRaises(RuntimeError):update.verify_signature(manifest,sig,pub)
            doc['assets']['linux-amd64']['filename']='../../escape'
            with self.assertRaises(ValueError):update.validate_manifest(doc,'v1.0.1')
            for v in ['v1.0','v1.0.0-rc1','v01.0.0','v1.0.0;reboot']:
                with self.assertRaises(ValueError):update.version(v)

    def test_failed_health_check_rolls_back_executable_without_network_reset(self):
        with tempfile.TemporaryDirectory()as td:
            root=pathlib.Path(td);state=root/'state';state.mkdir();binary=root/'natdeck';binary.write_bytes(b'old');candidate=root/'candidate';candidate.write_bytes(b'new');cfg=state/'config.json';cfg.write_text('{}')
            commands=[]
            def fake_run(*args,**kwargs):
                args=tuple(map(str,args));commands.append(args)
                if args[0]in (str(binary),str(candidate)):return 'same network plan'
                return 'stable'
            class FakeAPI:
                def call(self,*args):return {}
                def wait(self):
                    if binary.read_bytes()==b'new':raise RuntimeError('new service failed')
            class FakeGuard:
                def __init__(self,api):pass
                def checkpoint(self):pass
                def verify(self):pass
                def close(self):pass
            with patch.multiple(common,BINARY=binary,STATE=state,API=FakeAPI,RestartGuard=FakeGuard,
                run=fake_run,settings_hashes=lambda:{str(cfg):common.digest(cfg)},native_state=lambda:{},quic_snapshot=lambda:{},quic_preserve=lambda *_:None):
                with self.assertRaises(RuntimeError):common.guarded_binary_replace(candidate,root/'backup',root/'locks')
            self.assertEqual(binary.read_bytes(),b'old');self.assertEqual(cfg.read_text(),'{}')
            self.assertFalse(any(c[0]in ('conntrack','reboot')for c in commands))
            commands.clear();stop_failed=[False]
            def failed_stop(*args,**kwargs):
                if args==('systemctl','stop','natdeck')and not stop_failed[0]:
                    stop_failed[0]=True;raise RuntimeError('stop timeout')
                return fake_run(*args,**kwargs)
            with patch.multiple(common,BINARY=binary,STATE=state,API=FakeAPI,RestartGuard=FakeGuard,
                run=failed_stop,settings_hashes=lambda:{str(cfg):common.digest(cfg)},native_state=lambda:{},quic_snapshot=lambda:{},quic_preserve=lambda *_:None):
                with self.assertRaises(RuntimeError):common.guarded_binary_replace(candidate,root/'stop-backup',root/'locks')
            self.assertEqual(binary.read_bytes(),b'old')
            self.assertIn(('systemctl','start','natdeck'),commands)
            original_atomic=common.atomic
            for failure in ['checkpoint','commit','rollback-stop']:
                commands.clear();stops=[0]
                class ErrorGuard(FakeGuard):
                    def __init__(self,api):self.checkpoints=0
                    def checkpoint(self):
                        self.checkpoints+=1
                        if failure=='checkpoint'and self.checkpoints==2:raise RuntimeError('checkpoint failed')
                def error_run(*args,**kwargs):
                    result=fake_run(*args,**kwargs)
                    if args==('systemctl','stop','natdeck'):
                        stops[0]+=1
                        if failure=='rollback-stop'and stops[0]==2:raise RuntimeError('rollback stop timed out')
                    return result
                def error_atomic(path,data,mode=0o600):
                    original_atomic(path,data,mode)
                    if failure=='commit'and pathlib.Path(path)==binary and data==b'new':raise RuntimeError('post-rename sync failed')
                with patch.multiple(common,BINARY=binary,STATE=state,API=FakeAPI,RestartGuard=ErrorGuard,
                    run=error_run,atomic=error_atomic,settings_hashes=lambda:{str(cfg):common.digest(cfg)},native_state=lambda:{},quic_snapshot=lambda:{},quic_preserve=lambda *_:None):
                    with self.assertRaises(RuntimeError):common.guarded_binary_replace(candidate,root/('failure-'+failure),root/'locks')
                self.assertEqual(binary.read_bytes(),b'old',failure)
                self.assertIn(('systemctl','start','natdeck'),commands,failure)

if __name__=='__main__':unittest.main()

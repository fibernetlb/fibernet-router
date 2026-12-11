"""First-boot console setup. Never runs automatically during ISO boot."""
import datetime, getpass, ipaddress, json, os, pathlib, re, socket, sys
import yaml
from common import ADMIN, STATE, BINARY, atomic, json_write, run

def text(prompt,default=''):
    value=input(prompt+(' ['+default+']'if default else '')+': ').strip()
    return value or default

def initial_config(interface,cidr,gateway=''):
    c={'managementAddress':{'interface':interface,'cidr':cidr},'interfaces':[{'name':interface}],
       'addresses':[],'vlans':[],'routes':[],'forwardingGuards':[],'policyTables':[],'policyRules':[],'forwardingManaged':True,
       'nat':{'enabled':False,'wan':interface,'lan':interface,'subnets':[],'flowOffload':False,'firewallManaged':False},
       'bgp':{'enabled':False,'asn':0,'routerId':'','networks':[],'neighbors':[]}}
    if gateway:c['routerDefaultRoute']={'gateway':gateway,'interface':interface,'metric':100}
    return c

def management_netplan(interface,content,backup,netplan_dir=pathlib.Path('/etc/netplan')):
    """Replace installer NIC settings so Netplan cannot merge old addresses/routes."""
    directory=pathlib.Path(netplan_dir);backup=pathlib.Path(backup);backup.mkdir(mode=0o700,parents=True)
    changes=[]
    for path in sorted(directory.glob('*.yaml')):
        if path.is_symlink():raise ValueError('Review the linked Netplan file before setup: '+str(path))
        doc=yaml.safe_load(path.read_text())or {};network=doc.get('network',{})
        for section in ['bridges','bonds']:
            if any(interface in v.get('interfaces',[])for v in network.get(section,{}).values()):
                raise ValueError('Choose a management card that is not part of an installer bridge/bond')
        ethernets=network.get('ethernets',{})
        for name,settings in list(ethernets.items()):
            if name==interface or settings.get('set-name')==interface or settings.get('match',{}).get('name')==interface:
                ethernets.pop(name)
        if not ethernets:network.pop('ethernets',None)
        if doc!=yaml.safe_load(path.read_text()):changes.append((path,doc))
    for path,doc in changes:
        atomic(backup/path.name,path.read_bytes());atomic(path,yaml.safe_dump(doc,sort_keys=False).encode())
    atomic(directory/'99-fibernet-management.yaml',json.dumps(content,indent=2).encode())
    return [str(p)for p,_ in changes]

def start_router_services(run_command=run):
    errors=[]
    try:run_command('systemctl','enable','frr','natdeck-guard','natdeck-restore','natdeck','natdeck-tuning','fibernet-maintenance',timeout=120)
    except Exception as error:errors.append('enable startup services: '+str(error))
    for service in ['frr','natdeck-guard','natdeck-restore','natdeck-tuning','fibernet-maintenance']:
        try:run_command('systemctl','start',service,timeout=60)
        except Exception as error:errors.append(service+': '+str(error))
    # The repair dashboard must remain available after a restore/helper failure.
    run_command('systemctl','start','natdeck',timeout=60)
    return errors

def setup():
    if os.geteuid()!=0:raise ValueError('Run sudo fibernet-setup from the new machine console')
    if (STATE/'config.json').exists():raise ValueError('This router is already configured; use its dashboard for network changes')
    links=json.loads(run('ip','-j','link','show'))
    physical=[v['ifname']for v in links if (pathlib.Path('/sys/class/net')/v['ifname']/'device').exists()]
    if not physical:raise ValueError('No physical Ethernet interface was found')
    print('FIBER net lb — first-boot router setup')
    for i,name in enumerate(physical,1):print('%s. %s'%(i,name))
    selected=text('Management interface number','1')
    if not selected.isdigit()or not 1<=int(selected)<=len(physical):raise ValueError('Choose an interface from the list')
    interface=physical[int(selected)-1]
    addresses=json.loads(run('ip','-j','-4','address','show','dev',interface))[0].get('addr_info',[])
    default=next((v['local']+'/'+str(v['prefixlen'])for v in addresses if v.get('scope')=='global'),'')
    cidr=text('Static management IPv4/prefix',default)
    network=ipaddress.IPv4Interface(cidr)
    if network.ip.is_unspecified or network.ip.is_multicast or network.network.prefixlen==0:
        raise ValueError('Use a specific unicast management subnet')
    if network.network.prefixlen<31 and network.ip in (network.network.network_address,network.network.broadcast_address):
        raise ValueError('Management IP cannot be the subnet or broadcast address')
    defaults=json.loads(run('ip','-j','-4','route','show','default'))
    gateway=text('Management Internet gateway; blank for none',next((v.get('gateway','')for v in defaults if v.get('dev')==interface),''))
    if gateway:
        g=ipaddress.IPv4Address(gateway)
        if g not in network.network or g==network.ip:raise ValueError('Gateway must be a different address on this subnet')
    dns=text('DNS server IPv4 addresses, separated by spaces','1.1.1.1 8.8.8.8').split()
    if not 1<=len(dns)<=4:raise ValueError('Use one to four DNS servers')
    for value in dns:ipaddress.IPv4Address(value)
    password=getpass.getpass('New dashboard password (at least 12 characters): ')
    if len(password)<12 or len(password)>128 or any(ord(c)<32 for c in password):
        raise ValueError('Choose a dashboard password with 12–128 characters')
    if password!=getpass.getpass('Repeat dashboard password: '):raise ValueError('Passwords do not match')
    print('Management: %s on %s; dashboard https://%s:9443'%(network,interface,network.ip))
    if text('Type SETUP to configure this new machine')!='SETUP':raise ValueError('Setup cancelled')
    STATE.mkdir(mode=0o700,parents=True,exist_ok=True);ADMIN.mkdir(mode=0o700,parents=True,exist_ok=True)
    etc=pathlib.Path('/etc/natdeck');etc.mkdir(mode=0o700,exist_ok=True)
    candidate=ADMIN/'initial-config.json';json_write(candidate,initial_config(interface,str(network),gateway))
    # Render validates configuration without changing live networking.
    run(BINARY,'-state-dir',STATE,'-render',candidate)
    stamp=datetime.datetime.now(datetime.timezone.utc).strftime('%Y%m%dT%H%M%SZ')
    netplan=pathlib.Path('/etc/netplan/99-fibernet-management.yaml')
    if netplan.exists():raise ValueError('Existing FIBER management Netplan file requires manual review')
    content={'network':{'version':2,'renderer':'networkd','ethernets':{interface:{'dhcp4':False,
        'addresses':[str(network)],'nameservers':{'addresses':dns},'optional':True}}}}
    if gateway:content['network']['ethernets'][interface]['routes']=[{'to':'default','via':gateway,'metric':100}]
    # JSON is valid YAML; avoid interpolation of network values into shell/YAML.
    backup=ADMIN/'setup-netplan'/stamp
    changed=management_netplan(interface,content,backup)
    try:run('netplan','generate')
    except Exception:
        netplan.unlink()
        for original in backup.glob('*.yaml'):atomic(netplan.parent/original.name,original.read_bytes())
        run('netplan','generate');raise
    atomic('/etc/cloud/cloud.cfg.d/99-fibernet-network.cfg',b'network: {config: disabled}\n')
    json_write(STATE/'config.json',initial_config(interface,str(network),gateway))
    atomic(etc/'environment',('NATDECK_PASSWORD='+json.dumps(password,ensure_ascii=False)+'\n').encode())
    tls=etc/'tls';tls.mkdir(mode=0o700,exist_ok=True)
    host=socket.gethostname()
    if not re.fullmatch(r'[A-Za-z0-9_.-]{1,64}',host):host='fibernet-router'
    run('openssl','req','-x509','-newkey','rsa:3072','-sha256','-nodes','-days','825',
        '-keyout',tls/'server.key','-out',tls/'server.crt','-subj','/CN='+host,
        '-addext','subjectAltName=IP:127.0.0.1,IP:'+str(network.ip)+',DNS:localhost,DNS:'+host,timeout=60)
    (tls/'server.key').chmod(0o600);(tls/'server.crt').chmod(0o644)
    run('netplan','apply',timeout=60)
    service_errors=start_router_services()
    candidate.unlink(missing_ok=True)
    print('Dashboard: https://%s:9443'%network.ip)
    print('For a configuration backup, use: sudo fibernet-config restore-stage --file backup.fnbak')
    print('For signed application updates, use: sudo fibernet-update check')
    if service_errors:raise ValueError('Dashboard started; inspect and repair these services: '+'; '.join(service_errors))

if __name__=='__main__':
    try:setup()
    except Exception as e:print('Setup: '+str(e),file=sys.stderr);sys.exit(1)

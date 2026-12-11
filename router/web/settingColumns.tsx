import React from 'react';
type RecordData=Record<string,any>;
type Field=[string,string,any?];
const shared:Field[]=[['comment','Comment','']];
const matching:Field[]=[['sourceAddressLists','Client source lists',[]],['destinationAddressLists','Destination lists',[]],['sourceStaticSubnets','Static client sources',[]],['destinationStaticSubnets','Static destinations',[]],['sourceASNs','Source ASNs',[]],['destinationASNs','Destination ASNs',[]],['sourceASNPrefixes','Resolved source ASN prefixes',[]],['destinationASNPrefixes','Resolved destination ASN prefixes',[]],['sourceASNResolvedAt','Source ASN updated',''],['destinationASNResolvedAt','Destination ASN updated',''],['sourceExcludedSubnets','Excluded source subnets',[]],['destinationExcludedSubnets','Excluded destination subnets',[]],['sourceExcludedAddressLists','Excluded source lists',[]],['destinationExcludedAddressLists','Excluded destination lists',[]]];
const schemas:Record<string,Field[]>={
 bgp:[['enabled','Enabled',false],['asn','Local ASN'],['routerId','Router ID'],['networks','Originated networks',[]],['defaultDisabled','Default instance disabled',false],['noNetworkImportCheck','Originate without matching route',false]],
 nat:[['enabled','Enabled',false],['wan','WAN interface'],['lan','LAN interface'],['subnets','Client subnets',[]],['flowOffload','Software flow offload',false],['firewallManaged','Managed forwarding firewall',false]],
 quicLearning:[['interfaces','Observed client interfaces',[]],['ttlSeconds','Entry lifetime (seconds)'],['exclusions','Excluded destination subnets',[]]],
 destinationNat:[['name','Name'],['sources','Source subnets',[]],['destinations','Original destination subnets',[]],['protocol','Protocol','Any'],['sourcePorts','Source ports','Any'],['destinationPorts','Destination ports','Any'],['toAddress','Translated address'],['toPort','Translated port'],['returnVRF','Reply routing','Automatic'],['sourceExcludedSubnets','Excluded source subnets',[]],['destinationExcludedSubnets','Excluded destination subnets',[]],['disabled','Enabled',false]],
 sourceNat:[['name','Name'],['protocol','Protocol','Any'],['sourcePorts','Source ports','Any'],['destinationPorts','Destination ports','Any'],['sources','Client source subnets',[]],['destinations','Destination subnets',[]],['routingVRF','Routing target','NAT only'],['nextHop','Next hop','Existing routing'],['routingPriority','Routing priority'],['publicIP','Public source IP / pool'],['anyIngress','Any ingress',false],['ingress','Client ingress interface'],['egress','Internet interfaces',[]],['disabled','Enabled',false],...matching],
 policy:[['name','Name'],['priority','Priority'],['sources','Client source subnets',[]],['anyIngress','Any ingress',false],['ingress','Client ingress interface'],['destinations','Destinations',[]],['vrf','VRF'],['tableId','Routing table ID'],['disabled','Status',false],...matching],
 policyTable:[['id','ID'],['name','Name'],['gateway','Gateway'],['interface','Interface'],['metric','Metric'],['disabled','Status',false]],
 addressInventory:[['cidr','IP address / prefix'],['interface','System interface'],['disabled','Configured state',false]],
 address:[['cidr','IPv4 address / prefix'],['interface','System interface'],['disabled','Status',false]],
 vlan:[['label','Name'],['name','System interface'],['id','ID'],['parent','Parent'],['vrf','Routing context','Main'],['autoInterface','Automatic interface name',false],['disabled','Status',false]],
 route:[['destination','Destination'],['type','Route action','Forward through gateway'],['gateway','Gateway'],['interface','Interface'],['vrf','Routing context','Main'],['metric','Metric'],['disabled','Status',false]],
 neighbor:[['name','Name'],['address','Neighbor IPv4'],['remoteAs','Remote ASN'],['instance','Instance','Default'],['updateSource','Update source','Automatic'],['ebgpMultihop','eBGP multihop TTL',0],['nextHopSelf','Next-hop self',false],['exportPrepend','Export AS-path prepend',0],['importMode','Import policy','exact'],['unlimitedPrefixes','Unlimited received prefixes',false],['maxPrefixes','Max prefixes'],['import','Import prefixes',[]],['export','Export prefixes',[]],['exportRules','Export community rules',[]],['passwordSet','Authentication set',false],['clearPassword','Authentication removal requested',false],['disabled','Enabled',false]],
 bgpInstance:[['name','Instance'],['asn','ASN'],['routerId','Router ID'],['vrf','Routing context','Main'],['networks','Originated networks',[]],['noNetworkImportCheck','Originate without matching route',false],['disabled','Status',false]],
 vrf:[['name','Name'],['table','Routing table']],
 vrfClient:[['name','Name'],['vrf','VRF'],['sources','Client subnets',[]],['ingress','Ingress'],['gateway','Return gateway'],['defaultGateway','Provider gateway','BGP default'],['defaultInterface','Provider interface','BGP default'],['priority','First priority'],['steeringEnabled','Client steering',false]],
 addressList:[['name','Name'],['subnets','Subnets',[]],['disabled','Status',false]],
 firewall:[['name','Name'],['protocol','Protocol'],['destinationPort','Destination port'],['sources','Source subnets',[]],['destinations','Destination subnets',[]],['sourceExcludedSubnets','Excluded source subnets',[]],['destinationExcludedSubnets','Excluded destination subnets',[]],['ingress','Incoming interface','Any'],['egress','Outgoing interface','Any'],['tcpObservedOnly','TCP-observed destinations only',false],['disabled','Enabled',false]],
 guard:[['name','Name'],['ingress','Incoming interface'],['destination','Destination'],['egress','Allowed outgoing interface'],['disabled','Status',false]],
 netwatch:[['id','ID'],['name','Name'],['target','Target'],['interface','Interface','Automatic'],['interval','Probe interval (seconds)'],['timeout','Probe timeout (seconds)'],['failures','Failure threshold'],['recoveries','Recovery threshold'],['scriptTimeout','Script timeout (seconds)'],['upScript','Up script',''],['downScript','Down script',''],['runInitial','Run script on first result',false],['disabled','Enabled',false]],
 scheduler:[['enabled','Enabled',false],['time','Daily run time'],['timezone','Timezone']],
 tuning:[['interface','Interface'],['cpus','Selected CPUs',[]],['spreadIRQs','Spread IRQs',false],['alignXPS','Align XPS',false],['udpPorts','Hash UDP ports',false],['rpsMode','RPS mode','off'],['persistAtBoot','Persist at boot',false]],
 interface:[['name','Interface'],['vrf','Routing context'],['disabled','Configured state',false],['label','Interface name'],['parent','Parent'],['master','Master'],['mtu','MTU'],['macAddress','MAC address'],['kind','Link kind']],
 wireos:[['enabled','PBR enabled',false],['wanEnabled','Provider → WireOS enabled',false],['lanEnabled','Clients → WireOS enabled',false],['lanIngresses','Client ingress interfaces',[]],['wanIngresses','Internet ingress interfaces',[]],['wanAutomatic','Automatic Internet interfaces',false],['wanInterface','WireOS WAN interface'],['lanInterface','WireOS LAN interface'],['wanGateway','WireOS WAN gateway'],['lanGateway','WireOS LAN gateway'],['users','Client subnets',[]],['bypass','Bypass prefixes',[]],['tcpPorts','TCP ports',[]]],
};
function human(key:string){return key.replace(/([a-z0-9])([A-Z])/g,'$1 $2').replace(/^./,s=>s.toUpperCase()).replace(/Asn/g,'ASN').replace(/Ipv4/g,'IPv4')}
export function settingSearchText(value:any,key='',record:RecordData={}):string{
 if(value===null||value===undefined)return '';
 if(key==='password')return value?'Set':'Not set';
 if(typeof value==='boolean')return key==='disabled'?(value?'Disabled false':'Enabled true'):['enabled','steeringEnabled','wanEnabled','lanEnabled'].includes(key)?(value?'Enabled true':'Disabled false'):(value?'Yes true':'No false');
 const commentKey=key==='sourceStaticSubnets'?'sources':key==='destinationStaticSubnets'?'destinations':key;
 if(Array.isArray(value))return value.map(v=>{const text=typeof v==='object'?settingSearchText(v):/ASNs$/.test(key)?'AS'+v:String(v);return text+(record.prefixComments?.[commentKey]?.[String(v)]?' # '+record.prefixComments[commentKey][String(v)]:'')}).join('\n');
 if(typeof value==='object')return Object.entries(value).map(([k,v])=>human(k)+': '+settingSearchText(v,k)).join(' · ');
 return String(value);
}
type SettingColumn={key:string,label:string,searchText:string,node:React.ReactNode};
type CachedColumns={keys:string[],values:unknown[],columns:SettingColumn[]};
const columnsCache=new WeakMap<RecordData,Map<string,CachedColumns>>();
// Saved records and their nested subnet lists use immutable React updates.
// Keep formatted/searchable lists across live-counter refreshes; WeakMap keys
// let old configuration snapshots be collected instead of retaining history.
export function settingColumns(kind:string,record:RecordData):SettingColumn[]{
 const keys=Object.keys(record),cached=columnsCache.get(record)?.get(kind);
 if(cached&&keys.length===cached.keys.length&&keys.every((key,i)=>key===cached.keys[i]&&record[key]===cached.values[i]))return cached.columns;
 const columns=buildSettingColumns(kind,record),byKind=columnsCache.get(record)||new Map<string,CachedColumns>();
 byKind.set(kind,{keys,values:keys.map(key=>record[key]),columns});columnsCache.set(record,byKind);return columns;
}
function buildSettingColumns(kind:string,record:RecordData):SettingColumn[]{
 const schema=[...(schemas[kind]||[]),...shared],known=new Set(schema.map(([key])=>key));
 for(const key of Object.keys(record))if(!known.has(key)&&!['source','prefixComments','password'].includes(key)&&!(kind==='bgp'&&['neighbors','instances'].includes(key)))schema.push([key,human(key)]);
 return schema.filter(([key])=>key!=='comment').map(([key,label,defaultValue])=>{let value=record[key];if(key==='sources'&&value===undefined&&record.source)value=[record.source];if(key==='passwordSet')value=!!record.passwordSet||!!record.password;const actual=value===undefined||value===''?defaultValue:value;const searchText=settingSearchText(actual,key,record);const display=typeof actual==='boolean'?(key==='disabled'?(actual?'Disabled':'Enabled'):(actual?'Yes':'No')):searchText;const compact=Array.isArray(actual)&&actual.length>1?`${actual.length.toLocaleString()} entries · ${String(actual[0]).slice(0,50)}`:display.length>90?display.slice(0,87)+'…':display;return {key,label,searchText,node:<span className="setting-value" title={searchText}>{compact||'—'}</span>}});
}

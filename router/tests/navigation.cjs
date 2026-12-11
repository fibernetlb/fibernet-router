const assert=require('node:assert/strict');
const {navigationItems,settingsSections,routeSections,interfaceSections,isInterfaceView,readView,viewHash,navigationActive,readGraphInterface}=require('../build/view.cjs');
assert.deepEqual(navigationItems.slice(0,6).map(i=>i.label),['Overview','Interfaces','IP Address','BGP','Routing','VRF & client paths']);
assert.equal(navigationItems.length,15);
for(const label of ['IP Address','Forwarding guards','NAT & forwarding','Tools'])assert.ok(navigationItems.some(i=>i.label===label));
assert.ok(!navigationItems.some(i=>['Static routes','Policy routing','Routing table'].includes(i.label)));
for(const section of routeSections){
 const hash='#route/'+section.key,read=readView(hash);
 assert.equal(read.page,section.page);assert.equal(read.tab,section.tab||'IP addresses');assert.equal(viewHash(read.page,read.tab),hash);
 assert.ok(navigationActive(navigationItems.find(i=>i.key==='route'),read.page,read.tab));
}
for(const [old,canonical] of [['#routes','#route/table'],['#static-routes','#route/static'],['#policy','#route/policy'],['#settings/routes','#route/static'],['#settings/policy','#route/policy'],['#route','#route/static'],['#route/unknown','#route/static']]){
 const v=readView(old);assert.equal(viewHash(v.page,v.tab),canonical);
}
for(const section of settingsSections){const oldKey=section.key==='static-routes'?'routes':section.key;assert.equal(readView('#settings/'+oldKey).tab,section.label)}
assert.equal(readView('#invalid').page,'Overview');
assert.equal(readView('#settings/vlans/new').addingVLAN,true);assert.equal(readView('#vlans/new').addingVLAN,true);
assert.equal(viewHash('System Settings','VLANs',true),'#interfaces/vlan/new');
console.log('PASS: Route tabs, canonical and legacy links, refresh state, sidebar selection, retained sections and VLAN popup links.');

assert.equal(readView('#graphs/enp130s0f1.2260').page,'Graphs');
assert.equal(readGraphInterface('#graphs/enp130s0f1.2260'),'enp130s0f1.2260');
assert.equal(readGraphInterface('#graphs/%ZZ'),'');
assert.equal(readGraphInterface('#graphs/..%2Fetc'),'');
assert.equal(viewHash('Graphs','IP addresses',false,'enp130s0f1.2260'),'#graphs/enp130s0f1.2260');

assert.equal(readView('#tuning').page,'Tuning settings');assert.equal(viewHash('Tuning settings','IP addresses'),'#tuning');

assert.equal(readView('#source-nat').tab,'Source NAT');assert.equal(viewHash('System Settings','Source NAT'),'#source-nat');

assert.equal(readView('#vrf').tab,'VRF & client paths');assert.equal(readView('#settings/vrf').tab,'VRF & client paths');assert.equal(viewHash('System Settings','VRF & client paths'),'#vrf');assert.ok(navigationActive(navigationItems.find(i=>i.key==='vrf'),'System Settings','VRF & client paths'));
assert.equal(readView('#wireos').page,'WireOS PBR');
assert.equal(readView('#route/wireos').page,'WireOS PBR');
assert.equal(viewHash('WireOS PBR','IP addresses'),'#wireos');
assert.ok(navigationActive(navigationItems.find(i=>i.key==='wireos'),'WireOS PBR','IP addresses'));
assert.ok(!navigationActive(navigationItems.find(i=>i.key==='route'),'WireOS PBR','IP addresses'));
assert.ok(!routeSections.some(s=>s.key==='wireos'));

assert.equal(readView('#scheduler').page,'Scheduler');assert.equal(viewHash('Scheduler','IP addresses'),'#scheduler');assert.ok(navigationActive(navigationItems.find(i=>i.key==='scheduler'),'Scheduler','IP addresses'));

assert.deepEqual(interfaceSections.map(s=>s.label),['All interfaces','Ethernet','VLAN']);
for(const section of interfaceSections){const hash='#interfaces/'+section.key,v=readView(hash);assert.equal(v.tab,section.tab);assert.equal(viewHash(v.page,v.tab),hash);assert(isInterfaceView(v.page,v.tab));assert(navigationActive(navigationItems.find(i=>i.key==='interfaces'),v.page,v.tab))}
for(const [legacy,canonical] of [['#interfaces','#interfaces/all'],['#vlans','#interfaces/vlan'],['#settings/interfaces','#interfaces/all'],['#settings/vlans','#interfaces/vlan']]){const v=readView(legacy);assert.equal(viewHash(v.page,v.tab),canonical)}
assert(readView('#interfaces/vlan/new').addingVLAN);
console.log('PASS: interface tabs, Ethernet view, canonical links and refresh restoration.');

assert.deepEqual(routeSections.map(s=>s.label),['Dynamic Routes','Static Routes','Policy Routing','Routing Table']);
assert.equal(readView('#route/dynamic').page,'Dynamic routes');
assert.equal(viewHash('Dynamic routes','IP addresses'),'#route/dynamic');
console.log('PASS: Routing tabs include dynamic BGP routes and all existing routing views.');

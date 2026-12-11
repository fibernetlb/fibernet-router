import assert from 'node:assert/strict';
import {readFileSync,writeFileSync} from 'node:fs';
import {withClientReturnNextHop} from '../web/returnNextHop';
import type {VRFClient} from '../web/vrf';
const route=(destination:string,gateway='10.10.0.2',extra={})=>({destination,gateway,interface:'eth0.10',metric:100,...extra});
const path=(name:string,sources:string[],extra={})=>({name,vrf:'vrf-ogero',ingress:'eth0.10',gateway:'10.10.0.2',sources,priority:11000,steeringEnabled:true,...extra} as VRFClient);
const base={routes:[route('100.64.0.0/10'),route('95.214.212.0/24'),route('100.108.184.3/32'),route('192.168.0.0/16'),route('100.100.1.0/24','10.10.0.9'),route('100.100.2.0/24','10.10.0.2',{disabled:true}),route('100.100.3.0/24','10.10.0.2',{vrf:'vrf-other'})],vrfClients:[path('OGERO',['100.64.0.0/10','95.214.212.0/24']),path('Other',['192.168.0.0/16'],{vrf:'vrf-other',priority:11010})],marker:{keep:true}};
const before=JSON.stringify(base),next={...base.routes[0],gateway:'10.10.0.6'};
const result=withClientReturnNextHop(base,0,next);
assert.equal(JSON.stringify(base),before,'input must remain immutable');assert.deepEqual(result.clients,['OGERO']);assert.deepEqual(result.routes,['100.64.0.0/10','95.214.212.0/24','100.108.184.3/32','100.100.2.0/24']);
for(const i of [0,1,2,5])assert.equal(result.config.routes[i].gateway,'10.10.0.6');
for(const i of [3,4,6])assert.deepEqual(result.config.routes[i],base.routes[i]);
assert.equal(result.config.vrfClients[0].gateway,'10.10.0.6');assert.deepEqual(result.config.vrfClients[1],base.vrfClients[1]);assert.equal(result.config.routes[5].disabled,true);assert.deepEqual(result.config.marker,base.marker);
const same=withClientReturnNextHop(base,0,{...base.routes[0],metric:5});assert.deepEqual(same.clients,[]);assert.deepEqual(same.config.vrfClients,base.vrfClients);
for(const edited of [{...next,disabled:true},{...next,vrf:'vrf-other'},{...next,destination:'100.100.0.0/16'},{...next,interface:'eth1'}])assert.deepEqual(withClientReturnNextHop(base,0,edited).clients,[],'unrelated identity/state edits must retain validation');
// A shared prefix links another client path; propagate until every path is consistent.
const shared={...base,vrfClients:[...base.vrfClients,path('Shared',['95.214.212.0/24'],{vrf:'vrf-third',priority:11020})]};assert.deepEqual(withClientReturnNextHop(shared,0,next).clients,['OGERO','Shared']);
if(process.env.RETURN_NEXT_HOP_CONFIG){
 const input=JSON.parse(readFileSync(process.env.RETURN_NEXT_HOP_CONFIG,'utf8')),index=input.routes.findIndex((r:any)=>r.destination==='100.64.0.0/10'&&r.interface==='enp130s0f1.11'&&!r.vrf);
 assert.ok(index>=0);const updated=withClientReturnNextHop(input,index,{...input.routes[index],gateway:process.env.RETURN_NEXT_HOP_GATEWAY||'192.168.20.2'});
 assert.deepEqual(updated.clients,['OGERO client Internet']);assert.ok(updated.routes.includes('100.108.184.3/32'));
 writeFileSync('/var/tmp/return-next-hop-review.json',JSON.stringify(updated.config),{mode:0o600});
 console.log(JSON.stringify({result:'PASS',readOnlyCandidatePrepared:true,clients:updated.clients,routes:updated.routes}));
}else console.log('PASS: linked next-hop update, immutable drafts, specific routes, disabled rows, independent providers and shared paths');

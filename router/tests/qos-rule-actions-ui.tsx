import React from 'react';import {createRoot} from 'react-dom/client';import {SmartProfile} from '../web/qosSmart';import {AddressListsContext} from '../web/addressListBindings';
const w=window as any;w.__saves=[];w.__fail=false;
let config={enabled:true,provider:'wan0',client:'lan0',wireOSReturns:[],purchasedMbps:200,shaperMbps:195,ruleOrderByPosition:true,rules:[{name:'Web',priority:0,protocol:'tcp,udp',sourcePorts:'40000-50000',destinationPorts:'443,8443',sourceExcludedPorts:'45000-45010',destinationExcludedPorts:'443',sourceStaticSubnets:['100.100.100.0/22'],destinationAddressLists:['Servers'],destinationASNs:[13335],destinationASNPrefixes:['203.0.113.0/24'],destinationASNResolvedAt:'2026-11-27T00:00:00Z',comment:'Preserve this comment'},{name:'Web copy',priority:4,protocol:'icmp',disabled:true}]};
w.__original=structuredClone(config);
window.fetch=async(url,options)=>{let value:any;
 if(String(url).includes('/traffic'))value={revision:'traffic',rules:[],normal:{id:'normal',active:false},at:Date.now()/1000,graphs:[]};
 else {if(options?.method==='POST'){if(w.__fail)return new Response(JSON.stringify({error:'QoS changed; refresh'}),{status:409});const body=JSON.parse(String(options.body));w.__saves.push(body.config);config=body.config}value={config,revision:'r'+w.__saves.length,trafficRevision:'traffic',runtimeError:'',queueStats:'',readOnly:false}}
 return new Response(JSON.stringify(value),{headers:{'Content-Type':'application/json'}})
};
createRoot(document.getElementById('root')!).render(<main className="compact-console reference-console"><AddressListsContext.Provider value={[{name:'Servers',subnets:['203.0.113.0/24']}]}><SmartProfile links={[{ifname:'wan0'},{ifname:'lan0'}]} readOnly={false} pending={false}/></AddressListsContext.Provider></main>);

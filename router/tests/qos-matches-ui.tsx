import React from 'react';
import {createRoot} from 'react-dom/client';
import {SmartProfile} from '../web/qosSmart';
import {AddressListsContext} from '../web/addressListBindings';
let config={enabled:true,provider:'wan0',client:'lan0',wireOSReturns:[],purchasedMbps:200,shaperMbps:195,rules:[]};
const w=window as any;w.__saves=[];w.__lookups=[];
window.fetch=async(url,options)=>{
 const body=JSON.parse(String(options?.body||'{}'));let value:any;
 if(String(url).includes('asn-prefixes')){w.__lookups.push(body);value={sourcePrefixes:['198.51.100.0/24'],destinationPrefixes:['203.0.113.0/24'],sourceASNResolvedAt:new Date().toISOString(),destinationASNResolvedAt:new Date().toISOString(),results:[]}}
 else if(String(url).includes('/traffic'))value={revision:'traffic',rules:[],normal:{id:'normal',active:false},at:Date.now()/1000,graphs:[]};
 else {if(options?.method==='POST'){config=body.config;w.__saves.push(body.config)}value={config,revision:'r'+w.__saves.length,trafficRevision:'traffic',runtimeError:'',queueStats:'',readOnly:false}}
 return new Response(JSON.stringify(value),{headers:{'Content-Type':'application/json'}});
};
createRoot(document.getElementById('root')!).render(<main className="compact-console reference-console"><AddressListsContext.Provider value={[{name:'Clients',subnets:['100.100.100.0/22']},{name:'Servers',subnets:['203.0.113.0/24']},{name:'Excluded',subnets:['203.0.113.99/32']}]}><SmartProfile links={[{ifname:'wan0'},{ifname:'lan0'}]} readOnly={false} pending={false}/></AddressListsContext.Provider></main>);

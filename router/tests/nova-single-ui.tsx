import React,{useState} from 'react';
import {createRoot} from 'react-dom/client';
import {SourceNAT,type SourceNATRule} from '../web/sourceNat';
import {AddressListsContext} from '../web/addressListBindings';
import {useDialogWindows} from '../web/dialogWindows';
const w=window as any;w.__saves=[];
window.fetch=async url=>new Response(JSON.stringify(String(url).includes('/status')?{available:true,inactive:{},counters:{}}:{rules:[],unassigned:{id:'unassigned'},graphs:[],at:Date.now()/1000,collectionError:'',storageError:''}),{headers:{'Content-Type':'application/json'}});
function Fixture(){
 useDialogWindows();
 const [rules,setRules]=useState<SourceNATRule[]>([{name:'Nova fallback',sources:['0.0.0.0/0'],destinations:['0.0.0.0/0'],sourceExcludedAddressLists:['Real Subnets'],ingress:'',ingresses:['lan0','lan1'],egress:['wan1'],publicIP:'91.240.83.186',routingVRF:'vrf-nova',routingPriority:1}]);
 return <AddressListsContext.Provider value={[{name:'Real Subnets',subnets:['95.214.212.0/24']}]}><main className="compact-console reference-console"><SourceNAT rules={rules} links={[{ifname:'lan0',ifalias:'PPPoE clients'},{ifname:'lan1',ifalias:'DNS clients'},{ifname:'lan2',ifalias:'Cache clients'},{ifname:'wan0',ifalias:'OGERO'},{ifname:'wan1',ifalias:'Nova'}]} vrfs={[{name:'vrf-ogero',table:1101},{name:'vrf-nova',table:1103}]} ports={[{name:'wan0',vrf:'vrf-ogero'},{name:'wan1',vrf:'vrf-nova'}]} orderByPosition={true} busy={false} readOnly={false} onCommit={async next=>{w.__saves.push(next);setRules(next)}} onRouting={()=>{}}/></main></AddressListsContext.Provider>
}
createRoot(document.getElementById('root')!).render(<Fixture/>);

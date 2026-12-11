import React,{useState} from 'react';
import {createRoot} from 'react-dom/client';
import {FirewallPanel,type FirewallRule} from './firewall';
window.fetch=async()=>new Response(JSON.stringify({available:false,elements:[]}),{headers:{'Content-Type':'application/json'}});
function Review(){
 const [rules,setRules]=useState<FirewallRule[]>([{name:'Drop selected subnets',protocol:'any',destinationPort:0,sources:['100.100.100.0/22'],destinations:['203.0.113.0/24'],sourceExcludedSubnets:['100.100.100.5/32'],destinationExcludedSubnets:['203.0.113.53/32'],disabled:true},{name:'Existing UDP 443 rule',protocol:'udp',destinationPort:443,disabled:true}]);
 return <main className="compact-console reference-console"><FirewallPanel rules={rules} links={[{ifname:'enp130s0f1.11',ifalias:'Client VLAN 1020'},{ifname:'enp130s0f1.3565',ifalias:'OGERO'}]} busy={false} onCommit={async(next)=>{setRules(next);(window as any).__saved=next}}/></main>;
}
createRoot(document.getElementById('root')!).render(<Review/>);

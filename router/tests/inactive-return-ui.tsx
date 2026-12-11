import React,{useState} from 'react';
import {createRoot} from 'react-dom/client';
import {SourceNAT} from '../web/sourceNat';
const name='FIber net lb LanCache';let inactive=true;
window.fetch=async()=>({ok:true,json:async()=>({available:true,counters:{},inactive:inactive?{[name]:'Missing main-table return route for 192.168.254.14/32'}:{}})} as Response);
const rules=[{name,sources:['192.168.254.14/32'],destinations:['0.0.0.0/0'],ingress:'enp130s0f1.11',egress:['enp130s0f1.2259'],publicIP:'91.240.83.186',routingVRF:'vrf-nova',routingPriority:9}];
function Fixture(){const [key,setKey]=useState(0);return <div className="compact-console" style={{padding:20}}><button id="restore-route" onClick={()=>{inactive=false;setKey(key+1)}}>Restore dependency</button><SourceNAT key={key} rules={rules} links={[]} busy={false} readOnly={false} onCommit={async()=>{throw Error('Fixture must not change saved rules')}} onRouting={()=>{}}/></div>}
createRoot(document.getElementById('root')!).render(<Fixture/>);

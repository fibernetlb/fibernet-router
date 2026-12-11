import React,{useState} from 'react';
import {createRoot} from 'react-dom/client';
import {FirewallPanel,FirewallRule} from '../web/firewall';
const w=window as any;w.__saved=null;w.__failDNS=false;
window.fetch=async(input,options)=>{const path=String(input);if(path.endsWith('/resolve')){const body=JSON.parse(String(options?.body));return Response.json({records:Object.fromEntries(body.hostnames.map((name:string)=>[name,w.__failDNS?{error:'lookup failed',addresses:[]}:{addresses:['95.214.212.1/32']}]))})}if(path==='/api/firewall/dns')return Response.json({records:[],intervalSeconds:300,running:false});return Response.json({records:[],rows:[],supported:true})};
function Fixture(){const[rules,setRules]=useState<FirewallRule[]>([{name:'DNS test',protocol:'any',destinationPort:0}]);return <main className="compact-console reference-console"><FirewallPanel rules={rules} links={[]} busy={false} onCommit={async rows=>{w.__saved=structuredClone(rows);setRules(rows)}}/></main>}
createRoot(document.getElementById('root')!).render(<Fixture/>);

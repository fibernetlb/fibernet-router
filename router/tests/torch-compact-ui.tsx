import React,{useState} from 'react';
import {createRoot} from 'react-dom/client';
import {Torch} from '../web/torch';
import {Torch as Baseline} from '/var/tmp/natdeck-dnat-lists-20261126/natdeck/web/torch';
const flow={id:'one',source:'100.100.100.7',destination:'1.1.1.1',sourcePort:49152,destinationPort:443,protocol:'tcp',macProtocol:'ip',vlanID:1020,dscp:0,rxBytes:625000,txBytes:250000,rxMbps:5,txMbps:2,packets:1000,rxPackets:700,txPackets:300,rxPPS:700,txPPS:300};
(window as any).__requests=[];
window.fetch=async(_url,options)=>{const body=JSON.parse(String(options?.body||'{}'));(window as any).__requests.push(body);return new Response(JSON.stringify({mikrotik:true,interface:body.interface,interfaceRole:'client',collect:body.collect,direction:body.direction,seconds:1,at:new Date().toISOString(),flows:[flow],flowCount:1,capturedPackets:1000,limited:false,droppedPackets:0,untrackedPackets:0,matchedRxMbps:5,matchedTxMbps:2,matchedRxPPS:700,matchedTxPPS:300,rxMbps:20,txMbps:50,captureAddresses:null,sourceFilters:null,destinationFilters:null,sharedPublicIP:false,natMappings:null}),{headers:{'Content-Type':'application/json'}})};
function Fixture(){const [open,setOpen]=useState(true),View=location.search.includes('baseline')?Baseline:Torch;return <main className="compact-console reference-console">{open?<View links={[{ifname:'lan0',ifalias:'Client VLAN 1020',link_type:'ether'},{ifname:'wan0',ifalias:'OGERO',link_type:'ether'}]} onClose={()=>setOpen(false)}/>:<p id="closed">Closed</p>}</main>}
createRoot(document.getElementById('root')!).render(<Fixture/>);

import React,{useState} from 'react';
import {createRoot} from 'react-dom/client';
import {SourceNAT,type SourceNATRule} from '../web/sourceNat';
import {AddressListsContext} from '../web/addressListBindings';
import {useDialogWindows} from '../web/dialogWindows';
function Fixture(){useDialogWindows();const [rules,setRules]=useState<SourceNATRule[]>([{name:'Meta 6G/8G',sources:['100.100.60.0/22'],sourceAddressLists:['6G'],destinations:['157.240.0.0/16'],ingress:'lan0',egress:['wan0'],publicIP:'95.214.213.100',routingVRF:'vrf-farahnet',routingPriority:3,disabled:false}]),[saved,setSaved]=useState('');return <AddressListsContext.Provider value={[{name:'6G',subnets:['100.100.60.0/22']},{name:'8G',subnets:['100.100.80.0/22']},{name:'Real Subnets',subnets:['95.214.212.0/24']}]}><div className="compact-console" style={{padding:18}}><output id="saved-rule">{saved}</output><SourceNAT rules={rules} links={[{ifname:'lan0',ifalias:'PPPoE clients'},{ifname:'wan0',ifalias:'Farahnet Real'},{ifname:'wan1',ifalias:'Nova Real'}]} vrfs={[{name:'vrf-farahnet',table:1102}]} ports={[{name:'wan0',vrf:'vrf-farahnet'}]} busy={false} readOnly={false} onCommit={async next=>{setSaved(JSON.stringify(next));setRules(next)}} onRouting={()=>{}}/></div></AddressListsContext.Provider>}
createRoot(document.getElementById('root')!).render(<Fixture/>);

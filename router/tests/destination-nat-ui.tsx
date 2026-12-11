import React,{useState} from 'react';
import {createRoot} from 'react-dom/client';
import {DestinationNAT,type DestinationNATRule} from '../web/destinationNat';
import {AddressListsContext} from '../web/addressListBindings';
import {useDialogWindows} from '../web/dialogWindows';
function Fixture(){useDialogWindows();const[rules,setRules]=useState<DestinationNATRule[]>([{name:'Web service',ingress:['wan0'],destinations:['95.214.212.100/32'],toAddress:'192.168.10.10',toPort:443,protocol:'tcp',destinationPorts:'8443'}]);return <AddressListsContext.Provider value={[{name:'Clients',subnets:['100.64.0.0/10']},{name:'Public IPs',subnets:['95.214.212.101/32']}]}><div className="compact-console" style={{padding:16}}><output id="saved-rules">{JSON.stringify(rules)}</output><DestinationNAT rules={rules} links={[{ifname:'wan0',ifalias:'Provider one'},{ifname:'wan1',ifalias:'Provider two'},{ifname:'lan0',ifalias:'Clients'}]} vrfs={[{name:'vrf-isp',table:1101}]} busy={false} onCommit={async rows=>setRules(rows)}/></div></AddressListsContext.Provider>}
createRoot(document.getElementById('root')!).render(<Fixture/>);

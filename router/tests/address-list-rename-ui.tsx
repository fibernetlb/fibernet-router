import React,{useState} from 'react';
import {createRoot} from 'react-dom/client';
import {AddressListsPanel} from '../web/addressLists';
import {withAddressLists} from '../web/addressListData';
import {useDialogWindows} from '../web/dialogWindows';
function Fixture(){useDialogWindows();const [config,setConfig]=useState({addressLists:[{name:'eBGP Allow',subnets:['100.64.0.0/10'],comment:'Preserved comment',prefixComments:{subnets:{'100.64.0.0/10':'Clients'}}},{name:'Other',subnets:['192.0.2.0/24']}],sourceNATRules:[{sourceAddressLists:['eBGP Allow']}],policyRules:[{destinationExcludedAddressLists:['eBGP Allow']}]});return <div className="compact-console"><output id="saved-config">{JSON.stringify(config)}</output><AddressListsPanel items={config.addressLists} busy={false} onCommit={async(rows,rename)=>{setConfig(current=>withAddressLists(current,rows,rename))}}/></div>}
createRoot(document.getElementById('root')!).render(<Fixture/>);

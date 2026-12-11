import React from 'react';
import {renderToStaticMarkup} from 'react-dom/server';
import assert from 'node:assert/strict';
import {SourceNAT} from '../web/sourceNat';
import {InterfacesList,AddressesList,VLANsList,RoutesList,NeighborsList} from '../web/settingsLists';
import {AddressListsPanel} from '../web/addressLists';
import {PolicyPanels} from '../web/policy';
import {FirewallPanel} from '../web/firewall';
import {ForwardingGuardsPanel} from '../web/forwardingGuards';
import {VRFClientsPanel} from '../web/vrf';
import {Torch} from '../web/torch';
const noop=()=>{},commit=async()=>{},actions={busy:false,onEdit:noop,onRemove:noop,onState:noop};
const rows=[
 <SourceNAT rules={[{name:'NAT test',sources:['100.64.0.0/10'],publicIP:'95.214.212.100',ingress:'lan0',egress:['wan0']}]} links={[]} busy={false} readOnly={false} onCommit={commit} onRouting={noop}/>,
 <InterfacesList links={[{ifindex:1,ifname:'lan0',link_type:'ether'}]} vlans={[]} overrides={[]} protectedLinks={new Set()} rates={[]} busy={false} onState={noop} onVLANs={noop}/>,
 <AddressesList items={[{interface:'lan0',cidr:'10.0.0.1/24'}]} {...actions}/>,
 <VLANsList items={[{name:'eth0.11',parent:'eth0',id:11}]} rates={[]} {...actions}/>,
 <RoutesList items={[{interface:'wan0',destination:'1.1.1.0/24',gateway:'10.0.0.2',metric:1}]} {...actions}/>,
 <NeighborsList items={[{name:'Peer',address:'10.0.0.2',remoteAs:65001,import:[],export:[],maxPrefixes:100}]} {...actions}/>,
 <AddressListsPanel items={[{name:'Clients',subnets:['100.64.0.0/10']}]} busy={false} onCommit={commit}/>,
 <PolicyPanels tables={[{id:100,name:'Table',interface:'wan0',gateway:'10.0.0.2',metric:1}]} rules={[{name:'Policy',tableId:100,sources:['100.64.0.0/10'],ingress:'lan0',destinations:['1.1.1.0/24'],priority:1}]} busy={false} onAddTable={noop} onAddRule={noop} onEditTable={noop} onEditRule={noop} onTableState={noop} onRuleState={noop} onRemoveTable={noop} onRemoveRule={noop}/>,
 <FirewallPanel rules={[{name:'HTTPS',protocol:'udp',destinationPort:443}]} links={[]} busy={false} onCommit={commit}/>,
 <ForwardingGuardsPanel items={[{name:'Guard',ingress:'lan0',egress:'wan0',destination:'1.1.1.0/24'}]} busy={false} flowOffload={false} onAdd={noop} onEdit={noop} onRemove={noop} onState={noop}/>,
 <VRFClientsPanel vrfs={[]} clients={[{name:'Clients',vrf:'vrf-test',ingress:'lan0',gateway:'10.0.0.2',sources:['100.64.0.0/10'],priority:11000,steeringEnabled:true}]} busy={false} onCommit={commit}/>
];
for(const row of rows){const html=renderToStaticMarkup(row);assert.match(html,/>Torch<\/button>/)}
const capture=renderToStaticMarkup(<Torch links={[]} initialTarget={{title:'NAT test',interface:'lan0',scope:{kind:'source-nat',name:'NAT test'}}} onClose={noop}/>);assert.match(capture,/STOPPED/);assert.match(capture,/value="lan0"/);assert.match(capture,/Applied selection: NAT test/);
console.log('PASS: Torch actions present in network tables; rule popup starts stopped with selected ingress and scope');

import React,{useState} from 'react';
import {createRoot} from 'react-dom/client';
import {ReturnNextHopSummary} from '../web/returnNextHopSummary';
import {withClientReturnNextHop} from '../web/returnNextHop';
const base={routes:[{destination:'100.64.0.0/10',gateway:'10.10.0.2',interface:'enp130s0f1.11',metric:100},{destination:'95.214.212.0/24',gateway:'10.10.0.2',interface:'enp130s0f1.11',metric:100},{destination:'100.108.184.3/32',gateway:'10.10.0.2',interface:'enp130s0f1.11',metric:100}],vrfClients:[{name:'OGERO client Internet',vrf:'vrf-ogero',sources:['100.64.0.0/10','95.214.212.0/24'],gateway:'10.10.0.2',ingress:'enp130s0f1.11',priority:11000,steeringEnabled:true}]};
function Fixture(){const [route,setRoute]=useState(base.routes[0]),[saved,setSaved]=useState('');return <div className="compact-console" style={{padding:24}}><h1>Edit static return route</h1><form onSubmit={e=>{e.preventDefault();setSaved(JSON.stringify(withClientReturnNextHop(base,0,route).config))}}><label className="field">Next hop<input id="next-hop" value={route.gateway} onChange={e=>setRoute({...route,gateway:e.target.value})}/></label><ReturnNextHopSummary config={base} index={0} route={route}/><button id="save-route">Save to draft</button></form><output id="saved-route">{saved}</output></div>}
createRoot(document.getElementById('root')!).render(<Fixture/>);

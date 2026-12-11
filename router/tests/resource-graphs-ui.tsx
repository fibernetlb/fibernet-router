import React,{useState} from 'react';
import {createRoot} from 'react-dom/client';
import {ResourceGraphs} from '../web/resourceGraphs';
import type {ResourceKind} from '../web/resourceHistory';
function Fixture(){const[resource,setResource]=useState<ResourceKind|undefined>(),[live,setLive]=useState(true);return <div className="app compact-console reference-console"><main style={{width:'100%',height:'100vh',overflow:'auto',padding:16}}><button id="resource-overview" onClick={()=>setResource(undefined)}>Overview</button><button id="resource-pause" onClick={()=>setLive(v=>!v)}>Pause / resume</button><ResourceGraphs live={live} resource={resource} onOpen={setResource} onSelect={setResource}/></main></div>}
createRoot(document.getElementById('root')!).render(<Fixture/>);

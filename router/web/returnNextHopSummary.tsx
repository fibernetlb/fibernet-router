import React from 'react';
import {withClientReturnNextHop} from './returnNextHop';
import type {Route} from './settingsLists';
import type {VRFClient} from './vrf';
export function ReturnNextHopSummary({config,index,route}:{config:{routes:Route[],vrfClients?:VRFClient[]},index:number|null,route:Route}){
 if(index===null||!config.routes[index])return null;
 const change=withClientReturnNextHop(config,index,route);
 if(!change.clients.length)return null;
 return <div className="notice info compact" role="status"><strong>Linked return gateway update</strong><div>Client paths: {change.clients.join(', ')}</div><div>Return routes: {change.routes.join(', ')}</div><div>Next hop: <code>{route.gateway}</code> on <code>{route.interface}</code>. Save stages these changes together; Apply uses the rollback window.</div></div>;
}

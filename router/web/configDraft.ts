// Merge only whole configuration sections. Independent server updates are
// retained; overlapping edits are rejected instead of overwriting either copy.
function normalized(value:unknown):unknown{
 if(Array.isArray(value))return value.map(normalized);
 if(value&&typeof value==='object')return Object.fromEntries(Object.entries(value).filter(([,v])=>v!==undefined).sort(([a],[b])=>a.localeCompare(b)).map(([k,v])=>[k,normalized(v)]));
 return value;
}
const same=(a:unknown,b:unknown)=>JSON.stringify(normalized(a))===JSON.stringify(normalized(b));
const labels:Record<string,string>={addresses:'IP addresses',managementAddress:'Management address',vlans:'VLANs',interfaces:'Interfaces',routes:'Static routes',sourceNATRules:'Source NAT',sourceNATOrderByPosition:'Source NAT order',destinationNATRules:'Destination NAT',vrfs:'VRFs',vrfClients:'VRF client paths',bgp:'BGP',addressLists:'Address lists',routingRules:'Routing rules',policyRules:'Policy routing',policyTables:'Routing tables'};
export function mergeConfigDraft<T extends object>(base:T|null,draft:T,saved:T):T{
 if(!base)throw Error('Wait for the saved configuration to finish loading before saving.');
 const before=base as Record<string,unknown>,edited=draft as Record<string,unknown>,latest=saved as Record<string,unknown>,result:Record<string,unknown>={};
 const conflicts:string[]=[];
 for(const key of new Set([...Object.keys(before),...Object.keys(edited),...Object.keys(latest)])){
  if(same(edited[key],before[key]))result[key]=latest[key];
  else if(same(latest[key],before[key])||same(edited[key],latest[key]))result[key]=edited[key];
  else conflicts.push(labels[key]||key);
 }
 if(conflicts.length)throw Error('Saved configuration also changed in '+conflicts.join(', ')+'. Your draft was kept. Compare or discard those edits and reload before saving.');
 return structuredClone(result) as T;
}

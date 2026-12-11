import {createContext} from 'react';
export type BulkRecord={kind:string,value:Record<string,any>,protected?:boolean};
export type BulkAction={id:string,label:string};
export type BulkAdapter={locked?:boolean,notice?:string,actions:(rows:BulkRecord[])=>BulkAction[],apply:(action:string,rows:BulkRecord[])=>Promise<void>};
export const BulkActionsContext=createContext<BulkAdapter|null>(null);
const fingerprints=new WeakMap<object,string>();
export function recordFingerprint(value:unknown):string{
 if(value&&typeof value==='object'){const known=fingerprints.get(value);if(known!==undefined)return known;const result=Array.isArray(value)?'['+value.map(recordFingerprint).join(',')+']':'{'+Object.entries(value).filter(([,v])=>v!==undefined).sort(([a],[b])=>a.localeCompare(b)).map(([k,v])=>JSON.stringify(k)+':'+recordFingerprint(v)).join(',')+'}';fingerprints.set(value,result);return result}
 if(Array.isArray(value))return '['+value.map(recordFingerprint).join(',')+']';
 if(value&&typeof value==='object')return '{'+Object.entries(value).filter(([,v])=>v!==undefined).sort(([a],[b])=>a.localeCompare(b)).map(([k,v])=>JSON.stringify(k)+':'+recordFingerprint(v)).join(',')+'}';
 return JSON.stringify(value)??'null';
}
export const stateActions:BulkAction[]=[{id:'enable',label:'Enable selected'},{id:'disable',label:'Disable selected'},{id:'remove',label:'Remove selected'}];
// Each table commits a complete candidate once. Never replay per-row callbacks:
// those may close over the old array and overwrite earlier selections.
export function arrayBulk<T extends Record<string,any>>(items:T[],commit:(rows:T[])=>Promise<void>,options:{locked?:boolean,field?:string,positive?:boolean,remove?:boolean,copy?:boolean,notice?:string}={}):BulkAdapter{
 const field=options.field||'disabled';
 return {locked:options.locked,notice:options.notice,actions:rows=>rows.length&&rows.every(r=>items.some(v=>recordFingerprint(v)===recordFingerprint(r.value)))?[...stateActions.filter(a=>options.remove!==false||a.id!=='remove'),...(options.copy?[{id:'copy',label:'Copy selected rules'}]:[])]:[],async apply(action,rows){
  if(options.locked)throw Error('Wait for the current operation to finish.');
  const keys=new Set(rows.map(r=>recordFingerprint(r.value))),indices=items.flatMap((v,i)=>keys.has(recordFingerprint(v))?[i]:[]);
  if(indices.length!==rows.length)throw Error('Selected settings changed. Select the current rows again.');
  const chosen=new Set(indices);let next=structuredClone(items);
  if(action==='remove'){if(options.remove===false)throw Error('Removal is unavailable.');next=next.filter((_,i)=>!chosen.has(i))}
  else if(action==='copy'&&options.copy){const names=next.map(v=>String(v.name||''));for(const i of indices){const original=next[i];let n=1,name='';do{name=String(original.name||'Rule').slice(0,50)+' copy'+(n===1?'':' '+n);n++}while(names.includes(name));names.push(name);next.push({...structuredClone(original),name,[field]:options.positive?false:true})}}
  else if(action==='enable'||action==='disable'){next=next.map((v,i)=>chosen.has(i)?{...v,[field]:options.positive?action==='enable':action==='disable'}:v)}
  else throw Error('Select a supported action.');
  await commit(next);
 }};
}
const configPaths:Record<string,string[]>={address:['addresses'],addressInventory:['addresses'],vlan:['vlans'],route:['routes'],neighbor:['bgp','neighbors'],bgpInstance:['bgp','instances'],policy:['policyRules'],policyTable:['policyTables'],routingRule:['routingRules'],guard:['forwardingGuards'],sourceNat:['sourceNATRules'],destinationNat:['destinationNATRules'],firewall:['firewallRules'],addressList:['addressLists'],vrf:['vrfs'],vrfClient:['vrfClients']};
function arrayAt(config:Record<string,any>,path:string[]):Record<string,any>[]{let value:any=config;for(const key of path)value=value?.[key];return value||[]}
export function configBulkActions(config:Record<string,any>,rows:BulkRecord[]):BulkAction[]{
 if(rows.length===1&&['bgp','nat'].includes(rows[0].kind)&&!rows[0].protected&&recordFingerprint(config[rows[0].kind])===recordFingerprint(rows[0].value))return stateActions.filter(a=>a.id!=='remove');
 if(!rows.length||rows.some(r=>r.protected||!r.value||(!configPaths[r.kind]&&r.kind!=='interface')))return [];
 if(rows.some(r=>r.kind!=='interface'&&arrayAt(config,configPaths[r.kind]).filter(v=>recordFingerprint(v)===recordFingerprint(r.value)).length!==1))return [];
 return [...stateActions.filter(a=>a.id==='remove'?rows.every(r=>r.kind!=='interface'):rows.every(r=>r.kind!=='vrf')),...(rows.every(r=>['sourceNat','destinationNat','firewall','addressList','guard','routingRule','policy'].includes(r.kind))?[{id:'copy',label:'Copy selected rules'}]:[])];
}
export function changeConfigSelection<T extends Record<string,any>>(config:T,action:string,rows:BulkRecord[]):T{
 if(!configBulkActions(config,rows).some(a=>a.id===action))throw Error('Some selected items are protected or have changed. Select compatible current items.');
 const next=structuredClone(config),groups=new Map<string,{path:string[],keys:Set<string>}>();
 if(rows.length===1&&['bgp','nat'].includes(rows[0].kind)){next[rows[0].kind].enabled=action==='enable';return next}
 if(action==='copy'){
  const names=new Set(Object.values(configPaths).flatMap(path=>arrayAt(next,path).map(v=>v.name)).filter(Boolean)),priorities=new Set([...(next.policyRules||[]).map((v:any)=>v.priority),...(next.sourceNATRules||[]).map((v:any)=>v.routingPriority)]);
  for(const row of rows){const path=configPaths[row.kind],array=arrayAt(next,path);let n=1,name='';do{name=String(row.value.name||'Rule').slice(0,50)+' copy'+(n===1?'':' '+n);n++}while(names.has(name));names.add(name);const copy:Record<string,any>={...structuredClone(row.value),name,disabled:true};if(row.kind==='policy'||(row.kind==='sourceNat'&&(copy.routingVRF||copy.nextHop))){let priority=1;while(priorities.has(priority))priority++;priorities.add(priority);copy[row.kind==='policy'?'priority':'routingPriority']=priority}array.push(copy)}
  return next;
 }
 for(const row of rows){
  if(row.kind==='interface'){
   const vlan=(next.vlans||[]).find((v:any)=>v.name===row.value.name);
   if(vlan)vlan.disabled=action==='disable';else{const index=(next.interfaces||[]).findIndex((v:any)=>v.name===row.value.name);const patch={name:row.value.name,disabled:action==='disable'};if(index<0)next.interfaces.push(patch);else next.interfaces[index]={...next.interfaces[index],...patch}}
   continue;
  }
  const path=configPaths[row.kind],key=path.join('.');if(!groups.has(key))groups.set(key,{path,keys:new Set()});groups.get(key)!.keys.add(recordFingerprint(row.value));
 }
 for(const{path,keys}of groups.values()){
  const array=arrayAt(next,path),owner=path.slice(0,-1).reduce((v,k)=>v[k],next as Record<string,any>),field=path.at(-1)!;
  owner[field]=action==='remove'?array.filter(v=>!keys.has(recordFingerprint(v))):array.map(v=>keys.has(recordFingerprint(v))?{...v,...(field==='vrfClients'?{steeringEnabled:action==='enable'}:{disabled:action==='disable'})}:v);
 }
 return next;
}

import React from 'react';
import {PopupStateControl} from './popupState';
import type {VLAN,LinkState} from './settingsLists';

export function vlanParentOptions(links:LinkState[],physicalNames:string[],current:string){
 const byName=new Map(links.map(link=>[link.ifname,link]));
 return [...new Set([...physicalNames,...links.filter(link=>link.link_type==='ether'&&!link.linkinfo?.info_kind).map(link=>link.ifname),current])].filter(Boolean).map(name=>({name,label:byName.get(name)?.ifalias||'',available:byName.has(name)}));
}
export function patchVLANEditor(v:VLAN,patch:Partial<VLAN>,existing:boolean){
 if(existing&&((patch.parent!==undefined&&patch.parent!==v.parent)||(patch.id!==undefined&&patch.id!==v.id)))return {...patch,name:v.name,autoInterface:false};
 return patch;
}
export function VLANFields({v,onChange,vrfs,links,physicalNames,existing=false}:{v:VLAN,onChange:(patch:Partial<VLAN>)=>void,vrfs:{name:string}[],links:LinkState[],physicalNames:string[],existing?:boolean}){
 const field=(label:string,child:React.ReactNode,hint?:string)=><label className="field"><span>{label}</span>{child}{hint&&<small>{hint}</small>}</label>;
 return <><div className="vlan-editor-fields">
 {field('VLAN name',<input maxLength={64} placeholder="Customers" value={v.label||''} onChange={e=>onChange({label:e.target.value})}/>,'A descriptive name, also saved as the Linux interface alias.')}
 {field('VLAN ID',<input type="number" min="1" max="4094" value={v.id||''} onChange={e=>onChange(patchVLANEditor(v,{id:Number(e.target.value)},existing))}/>)}
 {field('Parent network card',<select required aria-label="VLAN parent network card" value={v.parent} onChange={e=>onChange(patchVLANEditor(v,{parent:e.target.value},existing))}><option value="">Select network card</option>{vlanParentOptions(links,physicalNames,v.parent).map(port=><option key={port.name} value={port.name}>{port.name}{port.label?' · '+port.label:''}{port.available?'':' · not currently present'}</option>)}</select>,existing?'Moving keeps the existing system interface name and all references. The target card must be enabled and carry this VLAN.':'All detected physical cards are listed, including cards without an IP address.')}
 {field('System interface',<input maxLength={15} readOnly={existing||!!v.autoInterface} placeholder="enp130s0f1.100" value={v.name} onChange={e=>onChange({name:e.target.value,autoInterface:false})}/>,existing?'The interface name stays unchanged when changing the VLAN ID or parent card.':v.autoInterface?'Generated from parent and VLAN ID; long names use a compact identifier.':'Manual interface name, at most 15 characters.')}
 </div>
 {field('Routing context',<select value={v.vrf||''} onChange={e=>onChange({vrf:e.target.value})}><option value="">Main</option>{vrfs.map(x=><option key={x.name}>{x.name}</option>)}</select>,'Changing context moves connected routes; stop dependent BGP and routes first.')}
 <div className="vlan-options"><label className="vlan-auto"><input type="checkbox" disabled={existing} checked={!!v.autoInterface} onChange={e=>onChange({autoInterface:e.target.checked})}/>Generate system interface automatically</label><PopupStateControl name={`VLAN ${v.label||v.name||v.id}`} disabled={v.disabled} onChange={disabled=>onChange({disabled})}/></div>
 {existing&&<p className="notice info compact">Change the VLAN ID or parent card without removing linked settings. Apply briefly recreates the VLAN and starts the rollback window. Configure the matching tag on the switch or peer before keeping changes. BGP sessions reconnect.</p>}
 </>;
}

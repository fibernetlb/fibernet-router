import React,{useRef,useState} from 'react';
import {ASNInputs} from './asnInputs';
import {ASNMatch} from './asnData';
import {TransportMatch,TransportMatchFields} from './transportMatch';
import {AddressListsContext,AddressListBindings} from './addressListBindings';
import {AddressList} from './addressListData';
import {HelpTip} from './helpTip';

export type PriorityEntry=ASNMatch&TransportMatch&{name:string,disabled?:boolean};
const tokens=(s:string)=>s.split(/[\s,;]+/).filter(Boolean);
export function QoSPriorityEntries({entries,lists,locked,onChange}:{entries:PriorityEntry[],lists:AddressList[],locked:boolean,onChange:(entries:PriorityEntry[])=>void}){
 const [selected,setSelected]=useState(0);const entry=entries[selected];const latest=useRef(entries);latest.current=entries;
 const patch=(p:Partial<PriorityEntry>)=>onChange(latest.current.map((r,i)=>i===selected?{...r,...p}:r));
 const add=(copy=false)=>{onChange([...entries,copy&&entry?{...structuredClone(entry),name:entry.name+' copy'}:{name:'Priority '+(entries.length+1)}]);setSelected(entries.length)};
 return <AddressListsContext.Provider value={lists}><div className="compact-row-actions"><button type="button" disabled={locked||entries.length>=64} onClick={()=>add()}>Add priority entry</button><HelpTip label="Priority matching">One QoS rule, multiple entries. Any enabled entry can grant priority. Inside an entry, populated fields must all match. Values within a field match any listed value. Source means the private client; destination means the Internet server. Service ports refer to the original outbound request. Existing priority client subnets also grant priority independently. Blank fields match any. Matching does not change routing or NAT. Resolve or refresh ASN snapshots here; reapply QoS after changing a referenced address list.</HelpTip></div>
 {entries.length>0&&<label className="field"><span>Priority entries</span><select aria-label="QoS priority entry" value={selected} onChange={e=>setSelected(Number(e.target.value))}>{entries.map((r,i)=><option key={i} value={i}>{i+1}. {r.name}{r.disabled?' (disabled)':''}</option>)}</select></label>}
 {entry&&<fieldset disabled={locked}><legend>Priority entry {selected+1}</legend><div className="compact-row-actions"><button type="button" onClick={()=>patch({disabled:!entry.disabled})}>{entry.disabled?'Enable entry':'Disable entry'}</button><button type="button" disabled={entries.length>=64} onClick={()=>add(true)}>Copy entry</button><button type="button" onClick={()=>{onChange(entries.filter((_,i)=>i!==selected));setSelected(Math.max(0,selected-1))}}>Remove entry</button></div><label className="field"><span>Entry name</span><input required maxLength={64} value={entry.name} onChange={e=>patch({name:e.target.value})}/></label>
 <TransportMatchFields value={entry} onChange={patch} labelPrefix="QoS"/>
 <div className="form-grid">{([['sourceStaticSubnets','Client source subnets'],['destinationStaticSubnets','Destination subnets'],['sourceExcludedSubnets','Excluded client subnets'],['destinationExcludedSubnets','Excluded destination subnets']] as const).map(([field,label])=><label className="field" key={selected+field}><span>{label}</span><textarea aria-label={label} rows={2} placeholder="Any · optional" defaultValue={(entry[field]||[]).join('\n')} onChange={e=>patch({[field]:tokens(e.target.value)})}/></label>)}</div>
 <AddressListBindings value={entry} onChange={patch}/>
 <ASNInputs key={selected} value={entry} sourceText={(entry.sourceStaticSubnets||[]).join('\n')} destinationText={(entry.destinationStaticSubnets||[]).join('\n')} onChange={patch} onResolved={(_src,_dst,p)=>patch(p)} helpOnDemand refreshHelp="QoS uses the resolved snapshot until you refresh it here and apply QoS. Static subnets stay saved when ASN prefixes are refreshed. Multiple ASNs are supported."/>
 <label className="field"><span>Entry comment</span><input maxLength={512} value={entry.comment||''} onChange={e=>patch({comment:e.target.value})}/></label></fieldset>}
 </AddressListsContext.Provider>;
}


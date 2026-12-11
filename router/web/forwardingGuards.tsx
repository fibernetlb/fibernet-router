import {InterfaceDropdown} from './interfaceDropdown';
import {PopupStateControl} from './popupState';
import {TorchButton,type TorchLaunch} from './torchActions';
import {DataTable} from './dataTable';
import React from 'react';

export type ForwardingGuard={comment?:string,prefixComments?:Record<string,Record<string,string>>,name:string,ingress:string,destination:string,egress:string,disabled?:boolean};
export function freshForwardingGuard():ForwardingGuard{return {name:'',ingress:'',destination:'',egress:'',disabled:true}}

function Field({label,hint,children}:{label:string,hint?:string,children:React.ReactNode}){return <label className="field"><span>{label}</span>{children}{hint&&<small>{hint}</small>}</label>}
function Enabled({name,disabled,locked,onChange}:{name:string,disabled?:boolean,locked?:boolean,onChange:(disabled:boolean)=>void}){return <PopupStateControl name={name} disabled={disabled} locked={locked} onChange={onChange}/>}

export function ForwardingGuardFields({value,onChange,flowOffload}:{value:ForwardingGuard,onChange:(patch:Partial<ForwardingGuard>)=>void,flowOffload:boolean}){return <>
 <div className="form-grid">
  <Field label="Guard name"><input autoFocus required maxLength={64} value={value.name} placeholder="Restricted destination path" onChange={e=>onChange({name:e.target.value})}/></Field>
  <Field label="Incoming interface"><InterfaceDropdown required list="interfaces" value={value.ingress} placeholder="Interface receiving client traffic" onChange={e=>onChange({ingress:e.target.value})}/></Field>
  <Field label="Destination IPv4 prefix" hint="Enter the exact network prefix to protect."><input required value={value.destination} placeholder="203.0.113.0/24" onChange={e=>onChange({destination:e.target.value})}/></Field>
  <Field label="Allowed outgoing interface"><InterfaceDropdown required list="interfaces" value={value.egress} placeholder="Only permitted outgoing interface" onChange={e=>onChange({egress:e.target.value})}/></Field>
 </div>
 <div className="notice info compact guard-editor-note">Traffic matching this incoming interface and destination is dropped if routing selects any other outgoing interface, including established connections. This guard does not enable forwarding or add routes.</div>
 <div className="popup-item-state"><Enabled name="Forwarding guard" disabled={value.disabled} onChange={disabled=>onChange({disabled})}/><small>New guards start disabled. Enable explicitly, then review and apply.</small></div>
 {flowOffload&&<div className="notice info compact guard-editor-note">Software flow offload must be turned off before this guard can be enabled.</div>}
 </>}

export function ForwardingGuardsPanel({items,busy,flowOffload,onAdd,onEdit,onRemove,onState,onCopy}:{items:ForwardingGuard[],busy:boolean,flowOffload:boolean,onAdd:()=>void,onEdit:(index:number)=>void,onCopy?:(index:number)=>void,onRemove:(index:number)=>void,onState:(index:number,disabled:boolean)=>void}){return <section className="panel compact-panel">
 <header className="panel-heading"><div><h2>Forwarding guards · {items.length}</h2><p>Drop matching traffic when it would leave through the wrong interface, including established connections.</p></div><button disabled={busy} onClick={onAdd}>+ Add forwarding guard</button></header>
 <div className="notice info compact guard-baseline-note"><strong>Keep the guard before cutover.</strong> Enable, apply and Keep it as a separate change first, so a later cutover rollback returns to a baseline containing the guard. Guards do not enable forwarding or add routes. Active guards cannot be combined with software flow offload.</div>
 {flowOffload&&<div className="notice info compact">Software flow offload is selected. Turn it off in NAT &amp; forwarding before enabling a guard.</div>}
 {items.length===0?<div className="empty">No forwarding guards configured. Add a guard to restrict an outgoing path.</div>:<div className="compact-table-scroll" role="region" aria-label="Forwarding guards" tabIndex={0}><DataTable className="compact-grid compact-guards" aria-label="Configured forwarding guards"><thead><tr><th scope="col">Name</th><th scope="col">Incoming interface</th><th scope="col">Destination</th><th scope="col">Allowed outgoing interface</th><th scope="col">Status</th><th scope="col">Actions</th></tr></thead><tbody>{items.map((g,i)=>{const name=g.name||`Guard ${i+1}`;return <tr data-settings={g} data-settings-kind="guard" data-edit={busy?undefined:()=>onEdit(i)} data-comment={g.comment||''} key={i} className={g.disabled?'item-disabled':undefined}><th scope="row" className="compact-name"><strong>{name}</strong></th><td><code>{g.ingress}</code></td><td><code>{g.destination}</code></td><td><code>{g.egress}</code></td><td><Enabled name={`Forwarding guard ${name}`} disabled={g.disabled} locked={busy} onChange={disabled=>onState(i,disabled)}/></td><td><div className="compact-row-actions"><button className="small" aria-label={`Edit forwarding guard ${name}`} disabled={busy} onClick={()=>onEdit(i)}>Edit</button><TorchButton disabled={busy} target={{title:name,interface:g.ingress,address:g.destination}}/>{onCopy&&<button className="small" disabled={busy} onClick={()=>onCopy(i)}>Copy</button>}<button className="danger small" aria-label={`Remove forwarding guard ${name}`} disabled={busy} onClick={()=>onRemove(i)}>Remove</button></div></td></tr>})}</tbody></DataTable></div>}
 </section>}

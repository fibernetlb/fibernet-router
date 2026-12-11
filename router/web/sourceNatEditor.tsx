import React,{useContext,useState} from 'react';
import {HelpTip,HelpField} from './helpTip';
import {CommentField} from './notesInputs';
import {EditorTabs} from './editorTabs';
import {ASNInputs} from './asnInputs';
import {AddressListsContext} from './addressListBindings';
import {SubnetExclusions,subnetExclusionHelp} from './subnetExclusions';
import {InterfaceSelection} from './interfaceSelection';
import {SourceNATIngress} from './sourceNatIngress';
import {SourceNATRoutingFields} from './sourceNatRouting';
import {interfaceVRF,type InterfaceContext} from './networkInterfaces';
import {TransportMatchFields} from './transportMatch';
import type {SourceNATRule} from './sourceNatData';
type Props={draft:SourceNATRule,onChange:(patch:Partial<SourceNATRule>)=>void,sourceText:string,onSources:(text:string)=>void,destinationText:string,onDestinations:(text:string)=>void,links:{ifname:string,ifalias?:string}[],vrfs:{name:string,table:number}[],vlans:InterfaceContext[],ports:InterfaceContext[],defaultPriority:number,orderByPosition:boolean};
function SourceNATListChoices({draft,onChange}:{draft:SourceNATRule,onChange:Props['onChange']}){
 const lists=useContext(AddressListsContext),[find,setFind]=useState('');
 return <div className="snat-list-choices"><label className="field"><span>Find address list</span><input type="search" placeholder="Search list names" value={find} onChange={e=>setFind(e.target.value)}/></label><div className="snat-list-grid">{([['sourceAddressLists','Client source lists'],['destinationAddressLists','Destination lists'],['sourceExcludedAddressLists','Excluded source lists'],['destinationExcludedAddressLists','Excluded destination lists']] as const).map(([field,label])=>{const selected=draft[field]||[],options=[...lists,...selected.filter(name=>!lists.some(l=>l.name===name)).map(name=>({name,disabled:true,subnets:[]}))];return <fieldset key={field}><legend>{label} · {selected.length} selected</legend>{selected.length>0&&<small className="snat-selected-lists">{selected.join(', ')}</small>}<div className="snat-list-scroll">{options.filter(l=>l.name.toLowerCase().includes(find.toLowerCase())).map(list=><label key={list.name}><input type="checkbox" checked={selected.includes(list.name)} onChange={e=>onChange({[field]:e.target.checked?[...selected,list.name]:selected.filter(n=>n!==list.name)})}/><span>{list.name}</span><small>{list.disabled?'Disabled':list.subnets.length+' subnets'}</small></label>)}{!options.length&&<HelpTip label="Address lists">Create reusable lists in Address Lists.</HelpTip>}</div></fieldset>})}</div></div>
}
export function SourceNATEditor({draft,onChange,sourceText,onSources,destinationText,onDestinations,links,vrfs,vlans,ports,defaultPriority,orderByPosition}:Props){
 return <EditorTabs sections={{
 General:<div className="snat-tab-fields">
 <label className="field"><span>Name</span><input required autoFocus aria-label="Source NAT rule name" maxLength={64} value={draft.name} onChange={e=>onChange({name:e.target.value})}/></label>
 <label className="field"><span>Chain</span><input readOnly value="srcnat"/></label>
 <SourceNATIngress draft={draft} onChange={onChange} links={links} vrfs={vrfs} vlans={vlans} ports={ports}/>
 <HelpField label="Src. Address" help="Static client source subnets, one per line. Address lists and ASNs are available in Advanced. Any source requires an exclusion."><textarea required={!draft.sourceASNs?.length&&!draft.sourceAddressLists?.length} rows={2} value={sourceText} onChange={e=>onSources(e.target.value)}/></HelpField>
 <HelpField label="Dst. Address" help="Static destination subnets combine with the lists and ASN prefixes in Advanced. Blank matches all destinations for NAT-only rules."><textarea rows={2} required={!!(draft.routingVRF||draft.nextHop)&&!draft.destinationASNs?.length&&!draft.destinationAddressLists?.length} placeholder="Any destination" value={destinationText} onChange={e=>onDestinations(e.target.value)}/></HelpField>
 <TransportMatchFields value={draft} onChange={onChange}/>
 </div>,
 Action:<div className="snat-tab-fields">
 <label className="field"><span>Action</span><input readOnly value="src-nat"/></label>
 <SourceNATRoutingFields hideDestinations orderByPosition={orderByPosition} draft={draft} destinations={destinationText} onDestinations={onDestinations} onChange={onChange} vrfs={vrfs} vlans={vlans} ports={ports} defaultPriority={defaultPriority}/>
 <label className="field"><span>To Addresses <HelpTip label="Public source IPv4 or pool">Enter one public IPv4 or a routed CIDR pool. For example, 95.214.212.128/26 uses all 64 addresses from .128 through .191. Existing connections keep their assigned address; new connections use the pool. All pool addresses must be available and routed to this provider.</HelpTip></span><input required aria-label="Source NAT public IPv4 or pool" placeholder="95.214.212.128/26" value={draft.publicIP} onChange={e=>onChange({publicIP:e.target.value})}/></label>
 <InterfaceSelection label="Internet egress interfaces" links={links.filter(l=>l.ifname!=='lo'&&l.ifname!==draft.ingress&&!draft.ingresses?.includes(l.ifname)&&(!draft.routingVRF||interfaceVRF(l.ifname,vlans,ports)===draft.routingVRF))} value={draft.egress} onChange={egress=>onChange({egress})}/>
 </div>,
 Advanced:<div className="snat-advanced-fields"><fieldset><legend>Address lists</legend><SourceNATListChoices draft={draft} onChange={onChange}/></fieldset><ASNInputs helpOnDemand value={draft} sourceText={sourceText} destinationText={destinationText} onChange={onChange} onResolved={(_sources,_destinations,patch)=>onChange(patch)}/><SubnetExclusions hideExplanation value={draft} onChange={onChange}/></div>,
 Comment:<CommentField value={draft.comment} onChange={comment=>onChange({comment})}/>
 }}/>;
}

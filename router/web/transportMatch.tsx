import React from 'react';
import {HelpField,HelpTip} from './helpTip';
export type TransportMatch={protocol?:string,sourcePorts?:string,destinationPorts?:string};
export const portProtocols=['tcp','udp','sctp'];
export const selectedProtocols=(text:string='')=>text.toLowerCase().trim().split(/[,;\s]+/).filter(p=>p&&p!=='any'&&p!=='all');
const supportsPorts=(rows:string[])=>rows.length>0&&rows.every(p=>portProtocols.includes(p));
export function checkTransportMatch(value:TransportMatch){
 const protocols=selectedProtocols(value.protocol);
 for(const field of ['sourcePorts','destinationPorts'] as const){const text=(value[field]||'').trim();if(!text||text==='any')continue;if(!supportsPorts(protocols))throw Error('Port filters require only TCP, UDP or SCTP protocols.');const fields=text.split(/[,;\s]+/);if(fields.length>32)throw Error('Use up to 32 ports or port ranges.');for(const field of fields){if(!/^\d+(?:[-:]\d+)?$/.test(field))throw Error('Enter ports such as 80,443 or 1024-65535.');const parts=field.split(/[-:]/).map(Number);if(parts[0]<1||parts[parts.length-1]>65535||parts[0]>parts[parts.length-1])throw Error('Ports must ascend within 1–65535.')}}
}
export function TransportMatchFields({value,onChange,labelPrefix="Source NAT"}:{value:TransportMatch,onChange:(patch:Partial<TransportMatch>)=>void,labelPrefix?:string}){
 const protocols=selectedProtocols(value.protocol),ports=supportsPorts(protocols);
 const change=(next:string[])=>onChange({protocol:next.length?[...new Set(next)].sort().join(','):undefined,...(!supportsPorts(next)?{sourcePorts:undefined,destinationPorts:undefined}:{})});
 return <div className="snat-transport-fields"><fieldset className="snat-protocol-choices"><legend>Protocols <HelpTip label="Protocols">Select one or more protocols. Any matches all IPv4 protocols. Port filters apply to every selected protocol and require only TCP, UDP or SCTP. Selecting another protocol clears port filters.</HelpTip></legend><div>{[['','Any'],['tcp','TCP'],['udp','UDP'],['sctp','SCTP'],['icmp','ICMP'],['gre','GRE'],['esp','ESP'],['ah','AH'],['igmp','IGMP'],['ospf','OSPF']].map(([p,label])=><label key={p}><input type="checkbox" aria-label={labelPrefix+' protocol '+(p||'any')} checked={p?protocols.includes(p):!protocols.length} onChange={e=>{if(!p){if(e.target.checked)change([])}else change(e.target.checked?[...protocols,p]:protocols.filter(v=>v!==p))}}/>{label}</label>)}</div></fieldset>{(['sourcePorts','destinationPorts'] as const).map((field,i)=><HelpField key={field} label={i?'Destination ports':'Source ports'} help={i?'Destination service ports. Blank = any. Use ports or ranges, for example 80,443 or 1024-65535.':'Original client source ports before NAT. Blank = any. Use ports or ranges, for example 40000-50000.'}><input aria-label={labelPrefix+(i?' destination ports':' source ports')} disabled={!ports} maxLength={512} placeholder="Any" value={value[field]||''} onChange={e=>onChange({[field]:e.target.value})}/></HelpField>)}</div>
}

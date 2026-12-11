import {parseFirewallAddresses} from './firewallDNSData';
import type {FirewallRule} from './firewall';
export const firewallSubnetFields=['sources','destinations','sourceExcludedSubnets','destinationExcludedSubnets'] as const;
export type FirewallSubnetField=typeof firewallSubnetFields[number];
export function checkedFirewallDraft(rule:FirewallRule,text:Record<FirewallSubnetField,string>):FirewallRule{
 const next:FirewallRule={...rule,name:rule.name.trim(),prefixComments:{...rule.prefixComments},domains:{},domainComments:{},dnsAddresses:{}};
 for(const key of firewallSubnetFields){const parsed=parseFirewallAddresses(text[key]);next[key]=parsed.prefixes;next.prefixComments![key]=parsed.comments;if(parsed.domains.length){next.domains![key]=parsed.domains;if(Object.keys(parsed.domainComments).length)next.domainComments![key]=parsed.domainComments;for(const name of parsed.domains)if(rule.dnsAddresses?.[name])next.dnsAddresses![name]=rule.dnsAddresses[name]}}
 if(!Object.keys(next.domains||{}).length)delete next.domains;if(!Object.keys(next.domainComments||{}).length)delete next.domainComments;if(!Object.keys(next.dnsAddresses||{}).length)delete next.dnsAddresses;
 if(next.protocol==='any')next.destinationPort=0;
 return next;
}
export function firewallSubnetSummary(rows?:string[],empty='Any'){return !rows?.length?empty:rows.length===1?rows[0]:`${rows[0]} +${rows.length-1}`}

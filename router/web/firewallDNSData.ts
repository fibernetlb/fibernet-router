import {formatPrefixes,prefixLines} from './notes';
import {canonicalIPv4Prefix} from './policyData';
import type {FirewallRule} from './firewall';
import type {FirewallSubnetField} from './firewallData';

export function canonicalFirewallHostname(value:string){
 const name=value.trim().toLowerCase().replace(/\.$/,'');
 if(!name||name.length>253||/^\d+\.\d+\.\d+\.\d+$/.test(name)||name.split('.').some(label=>!label||label.length>63||!/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?$/.test(label)))return null;
 return name;
}
export function parseFirewallAddresses(text:string){
 const parsed=prefixLines(text);if(parsed.errors.length)throw Error(parsed.errors.join(' '));const prefixes:string[]=[],domains:string[]=[],comments:Record<string,string>={},domainComments:Record<string,string>={};
 for(const token of parsed.tokens){const ip=canonicalIPv4Prefix(token)||canonicalIPv4Prefix(token+'/32');if(ip){if(!prefixes.includes(ip))prefixes.push(ip);if(parsed.comments[token])comments[ip]=parsed.comments[token];continue}const domain=canonicalFirewallHostname(token);if(!domain)throw Error('Invalid IPv4 subnet or hostname: '+token);if(!domains.includes(domain))domains.push(domain);if(parsed.comments[token])domainComments[domain]=parsed.comments[token]}
 if(prefixes.length>256||domains.length>16)throw Error('Use at most 256 static subnets and 16 hostnames in each Firewall field.');
 return {prefixes,domains,comments,domainComments};
}
export function firewallAddressText(rule:FirewallRule,key:FirewallSubnetField){return [formatPrefixes(rule[key]||[],rule.prefixComments?.[key]),formatPrefixes(rule.domains?.[key]||[],rule.domainComments?.[key])].filter(Boolean).join('\n')}
export function firewallAddressTitle(rule:FirewallRule,key:FirewallSubnetField){return [...(rule[key]||[]),...(rule.domains?.[key]||[]).map(name=>name+' → '+(rule.dnsAddresses?.[name]?.join(', ')||'Unresolved'))].join('\n')}

export async function resolveFirewallRules(rules:FirewallRule[]){
 const hostnames=[...new Set(rules.flatMap(rule=>Object.values(rule.domains||{}).flatMap(rows=>rows||[])))];if(!hostnames.length)return rules;
 const response=await fetch('/api/firewall/dns/resolve',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:JSON.stringify({hostnames})});const value=await response.json();if(!response.ok)throw Error(value.error||'DNS lookup failed');
 return rules.map(rule=>{const names=[...new Set(Object.values(rule.domains||{}).flatMap(rows=>rows||[]))];if(!names.length)return rule;const dnsAddresses:Record<string,string[]>={};for(const name of names){const rows=value.records?.[name]?.addresses?.length?value.records[name].addresses:rule.dnsAddresses?.[name];if(!rows?.length&&!rule.disabled)throw Error('Cannot enable this rule: '+name+' has no resolved IPv4 address.');if(rows?.length)dnsAddresses[name]=rows}return {...rule,dnsAddresses}});
}

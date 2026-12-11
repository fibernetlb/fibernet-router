import {addressListMembers,type AddressList} from './addressListData';
import {prefixLines} from './notes';
import {checkASNResolution,combinedASNSubnets,savedASNSubnets,type ASNMatch} from './asnData';
export type PolicyTable={autoInterface?:boolean,force?:boolean,comment?:string,prefixComments?:Record<string,Record<string,string>>,id:number,name:string,gateway:string,interface:string,metric:number,disabled?:boolean};
export type PolicyRule=ASNMatch&{vrf?:string,name:string,tableId:number,sources?:string[],source?:string,ingress:string,destinations:string[],priority:number,disabled?:boolean};
export const POLICY_PREFIX_LIMIT=8192;
export const POLICY_TOTAL_PREFIX_LIMIT=32768;
export function policySources(rule:PolicyRule):string[]{return rule.sources!==undefined?rule.sources:rule.source?[rule.source]:[]}

export function canonicalIPv4Prefix(value:string):string|null{
 const match=/^(\d{1,3})\.(\d{1,3})\.(\d{1,3})\.(\d{1,3})\/(\d{1,2})$/.exec(value.trim());
 if(!match)return null;
 const octets=match.slice(1,5);
 if(octets.some(v=>Number(v)>255||(v.length>1&&v.startsWith('0'))))return null;
 const bits=Number(match[5]);if(bits>32)return null;
 const address=octets.reduce((n,v)=>n*256+Number(v),0)>>>0;
 const mask=bits===0?0:(0xffffffff<<(32-bits))>>>0;
 const network=(address&mask)>>>0;
 return [24,16,8,0].map(shift=>(network>>>shift)&255).join('.')+'/'+bits;
}

export function parsePolicyPrefixes(text:string){
 const lines=prefixLines(text),tokens=lines.tokens,comments:Record<string,string>={};
 const unique=new Set<string>(),invalid:string[]=[];let invalidCount=lines.errors.length,duplicates=0,normalized=0;invalid.push(...lines.errors);
 for(const token of tokens){const canonical=canonicalIPv4Prefix(token);if(!canonical){invalidCount++;if(invalid.length<3)invalid.push(token.slice(0,64));continue}if(lines.comments[token])comments[canonical]=lines.comments[token];if(canonical!==token)normalized++;if(unique.has(canonical))duplicates++;else unique.add(canonical)}
 return {prefixes:[...unique],comments,invalid,invalidCount,duplicates,normalized,tooMany:unique.size>POLICY_PREFIX_LIMIT};
}
export const parsePolicyDestinations=parsePolicyPrefixes;

export function nextPolicyTableId(tables:PolicyTable[]){const used=new Set(tables.map(t=>t.id));for(let id=100;id<=19999;id++){if(!used.has(id)&&![253,254,255].includes(id))return id}return 100}
export function nextPolicyPriority(rules:PolicyRule[]){const used=new Set(rules.map(r=>r.priority));for(let p=10;p<=65535;p+=10)if(!used.has(p))return p;for(let p=1;p<=65535;p++)if(!used.has(p))return p;return 10}
export function freshPolicyTable(tables:PolicyTable[],iface:string):PolicyTable{return {id:nextPolicyTableId(tables),name:'',gateway:'',interface:iface,metric:100,disabled:false}}
export function freshPolicyRule(rules:PolicyRule[],tables:PolicyTable[],ingress:string):PolicyRule{return {name:'',tableId:tables[0]?.id||100,sources:[],ingress,destinations:[],priority:nextPolicyPriority(rules),disabled:false}}

function checkedPrefixes(text:string,kind:'source'|'destination',otherCount:number):string[]{
 const parsed=parsePolicyPrefixes(text);
 if(parsed.invalidCount)throw new Error(`Invalid ${kind} subnet${parsed.invalidCount===1?'':'s'}: ${parsed.invalid.join(', ')}${parsed.invalidCount>3?'…':''}. Enter IPv4 CIDRs such as 10.20.0.0/16.`);
 if(!parsed.prefixes.length)throw new Error(`Enter at least one ${kind} subnet.`);
 if(parsed.tooMany)throw new Error(`A rule can contain at most ${POLICY_PREFIX_LIMIT.toLocaleString()} ${kind} subnets.`);
 if(parsed.prefixes.length+otherCount>POLICY_TOTAL_PREFIX_LIMIT)throw new Error(`All rules together can contain at most ${POLICY_TOTAL_PREFIX_LIMIT.toLocaleString()} ${kind} subnets.`);
 return parsed.prefixes;
}

export function checkedPolicyRule(rule:PolicyRule,sourceText:string,destinationText:string,tables:PolicyTable[],otherRules:PolicyRule[],lists:AddressList[]=[]):PolicyRule{
 checkASNResolution(rule);
 const staticSources=parsePolicyPrefixes(sourceText),staticDestinations=parsePolicyPrefixes(destinationText);
 if(staticSources.invalidCount||staticSources.tooMany||staticDestinations.invalidCount||staticDestinations.tooMany)throw new Error('Enter valid static IPv4 subnets, up to 8,192 per side.');
 const sources=checkedPrefixes(combinedASNSubnets(rule,'source',[...staticSources.prefixes,...addressListMembers(lists,rule.sourceAddressLists)],policySources(rule)).join('\n'),'source',otherRules.reduce((n,r)=>n+policySources(r).length,0));
 const destinations=checkedPrefixes(combinedASNSubnets(rule,'destination',[...staticDestinations.prefixes,...addressListMembers(lists,rule.destinationAddressLists)],rule.destinations).join('\n'),'destination',otherRules.reduce((n,r)=>n+r.destinations.length,0));
 const target=tables.find(t=>t.id===rule.tableId);
 if(!target&&!rule.vrf)throw new Error('Select an existing routing table or VRF.');
 const ingress=rule.ingress.trim();
 if(!ingress)throw new Error('Choose the interface that receives client traffic.');
 if(sources.includes('0.0.0.0/0')&&(!rule.vrf&&ingress===target?.interface.trim()))throw new Error('A shared ingress and egress interface requires explicit client source subnets; 0.0.0.0/0 is not allowed.');
 if(otherRules.some(r=>r.priority===rule.priority))throw new Error('Rule priority is already used. Choose a unique priority.');
 const next={...rule,...savedASNSubnets(rule,staticSources.prefixes,staticDestinations.prefixes,policySources(rule),rule.destinations),name:rule.name.trim(),prefixComments:{...rule.prefixComments,sources:staticSources.comments,destinations:staticDestinations.comments},sources,ingress,destinations};delete next.source;return next;
}

export function checkedPrefixNotes(text:string){const p=parsePolicyPrefixes(text);if(p.invalidCount||p.tooMany)throw new Error("Invalid subnet or comment: "+(p.invalid.join(", ")||"too many entries"));return p}

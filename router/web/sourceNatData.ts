import {checkTransportMatch,type TransportMatch} from './transportMatch';
import {addressListMembers,type AddressList} from './addressListData';
import {checkASNResolution,combinedASNSubnets,savedASNSubnets,type ASNMatch} from './asnData';
import {parsePolicyPrefixes} from './policyData';
export type SourceNATRule=ASNMatch&TransportMatch&{name:string,source?:string,sources?:string[],destinations?:string[],routingVRF?:string,nextHop?:string,routingPriority?:number,publicIP:string,anyIngress?:boolean,ingresses?:string[],ingress:string,egress:string[],disabled?:boolean};
export const sourceNATSources=(r:SourceNATRule)=>r.sources?.length?r.sources:r.source?[r.source]:[];
export const parseSourceNATSubnets=(text:string)=>parsePolicyPrefixes(text).prefixes;
export function sourceNATDraft(draft:SourceNATRule,sources:string,destinations:string,lists:AddressList[]=[]):SourceNATRule{
 if(draft.ingresses!==undefined&&(!draft.ingresses.length||draft.ingresses.length>32||new Set(draft.ingresses).size!==draft.ingresses.length||draft.anyIngress||draft.ingress))throw new Error('Select 1–32 unique client interfaces.');
 checkTransportMatch(draft);
 checkASNResolution(draft);
 const staticDestinations=parsePolicyPrefixes(destinations);
 const effectiveDestinations=combinedASNSubnets(draft,'destination',[...staticDestinations.prefixes,...addressListMembers(lists,draft.destinationAddressLists)],draft.destinations||[]);
 const parsed=parsePolicyPrefixes(effectiveDestinations.join("\n"));
 if(staticDestinations.invalidCount||staticDestinations.tooMany)throw new Error("Enter valid static destination subnets.");
 if(parsed.invalidCount||parsed.tooMany)throw new Error('Enter valid IPv4 destination subnets, up to 8,192 entries.');
 if((draft.routingVRF||draft.nextHop?.trim())&&!parsed.prefixes.length)throw new Error('Enter destination subnets for the combined route and NAT rule.');
 if(draft.nextHop?.trim()&&(!/^([0-9]{1,3}\.){3}[0-9]{1,3}$/.test(draft.nextHop.trim())||draft.nextHop.trim().split(".").some(n=>Number(n)>255)||draft.egress.length!==1))throw new Error("Enter an IPv4 next hop and select exactly one Internet egress interface.");
 const staticSources=parsePolicyPrefixes(sources);
 if(staticSources.invalidCount||staticSources.tooMany)throw new Error("Enter valid static source subnets.");
 const effectiveSources=combinedASNSubnets(draft,'source',[...staticSources.prefixes,...addressListMembers(lists,draft.sourceAddressLists)],sourceNATSources(draft));
 if(effectiveSources.includes('0.0.0.0/0')&&!(draft.sourceExcludedSubnets?.length||addressListMembers(lists,draft.sourceExcludedAddressLists).length))throw new Error('Any source requires an excluded source subnet or enabled source address list.');
 if(effectiveSources.length>8192)throw new Error("Combined sources exceed 8,192 subnets.");
 const {source:_legacy,...rest}=savedASNSubnets(draft,staticSources.prefixes,staticDestinations.prefixes,sourceNATSources(draft),draft.destinations||[]) as SourceNATRule;
 return {...rest,protocol:draft.protocol?.trim().toLowerCase()||undefined,sourcePorts:draft.sourcePorts?.trim()||undefined,destinationPorts:draft.destinationPorts?.trim()||undefined,name:draft.name.trim(),prefixComments:{...draft.prefixComments,sources:staticSources.comments,destinations:staticDestinations.comments},sources:effectiveSources,destinations:parsed.prefixes.length?parsed.prefixes:undefined,publicIP:draft.publicIP.trim(),routingVRF:draft.routingVRF||undefined,nextHop:draft.nextHop?.trim()||undefined,routingPriority:draft.routingVRF||draft.nextHop?.trim()?draft.routingPriority:undefined};
}

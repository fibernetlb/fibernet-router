export type ASNMatch={sourceAddressLists?:string[],destinationAddressLists?:string[],sourceExcludedAddressLists?:string[],destinationExcludedAddressLists?:string[],sourceExcludedSubnets?:string[],destinationExcludedSubnets?:string[],comment?:string,prefixComments?:Record<string,Record<string,string>>,sourceStaticSubnets?:string[],destinationStaticSubnets?:string[],sourceASNPrefixes?:string[],destinationASNPrefixes?:string[],sourceASNs?:number[],destinationASNs?:number[],sourceASNResolvedAt?:string,destinationASNResolvedAt?:string};
export function parseASNs(text:string):number[]{
 const tokens=text.split(/[\s,;]+/).filter(Boolean),result:number[]=[];
 for(const token of tokens){if(!/^(?:AS)?[0-9]+$/i.test(token))throw new Error('Enter ASNs such as AS32934 or 32934, separated by spaces or commas.');const n=Number(token.replace(/^AS/i,''));if(!Number.isSafeInteger(n)||n<1||n>4294967294)throw new Error('ASN must be 1–4294967294.');if(!result.includes(n))result.push(n)}
 if(result.length>16)throw new Error('Use at most 16 ASNs per side.');return result;
}
export function checkASNResolution(value:ASNMatch){
 for(const [asns,stamp] of [[value.sourceASNs,value.sourceASNResolvedAt],[value.destinationASNs,value.destinationASNResolvedAt]] as const){if(asns?.length&&(!stamp||!Number.isFinite(Date.parse(stamp))))throw new Error('Resolve the ASNs before saving the rule.');}
}
export const clearSourceASN:ASNMatch={sourceASNs:undefined,sourceASNResolvedAt:undefined};
export const clearDestinationASN:ASNMatch={destinationASNs:undefined,destinationASNResolvedAt:undefined};
export const asnLabel=(asns?:number[])=>asns?.map(n=>'AS'+n).join(', ')||'';

// Legacy ASN-only rules used the effective subnet list as their saved snapshot.
export function staticASNSubnets(value:ASNMatch,side:'source'|'destination',effective:string[]):string[]{
 const ids=side==='source'?value.sourceASNs:value.destinationASNs;
 return (ids?.length||(side==='source'?value.sourceAddressLists:value.destinationAddressLists)?.length)?(side==='source'?value.sourceStaticSubnets:value.destinationStaticSubnets)||[]:effective;
}
export function learnedASNSubnets(value:ASNMatch,side:'source'|'destination',effective:string[]):string[]{
 const ids=side==='source'?value.sourceASNs:value.destinationASNs;
 return (ids?.length||(side==='source'?value.sourceAddressLists:value.destinationAddressLists)?.length)?(side==='source'?value.sourceASNPrefixes:value.destinationASNPrefixes)||effective:[];
}
export function combinedASNSubnets(value:ASNMatch,side:'source'|'destination',staticRows:string[],effective:string[]):string[]{
 const rows=[...new Set([...staticRows,...learnedASNSubnets(value,side,effective)])];
 const address=(p:string)=>p.split('/')[0].split('.').reduce((n,v)=>n*256+Number(v),0)>>>0;
 rows.sort((a,b)=>Number(a.split('/')[1])-Number(b.split('/')[1])||address(a)-address(b));
 const accepted=new Set<string>(),out:string[]=[];
 for(const p of rows){const bits=Number(p.split('/')[1]),ip=address(p);let covered=false;
  for(let n=0;n<bits;n++){const network=n===0?0:(ip&((0xffffffff<<(32-n))>>>0))>>>0;if(accepted.has(network+'/'+n)){covered=true;break}}
  if(!covered){accepted.add(ip+'/'+bits);out.push(p)}
 }return out;
}
export function savedASNSubnets(value:ASNMatch,staticSources:string[],staticDestinations:string[],sources:string[],destinations:string[]):ASNMatch{
 return {...value,sourceStaticSubnets:(value.sourceASNs?.length||value.sourceAddressLists?.length)?staticSources:undefined,destinationStaticSubnets:(value.destinationASNs?.length||value.destinationAddressLists?.length)?staticDestinations:undefined,sourceASNPrefixes:value.sourceASNs?.length?learnedASNSubnets(value,'source',sources):undefined,destinationASNPrefixes:value.destinationASNs?.length?learnedASNSubnets(value,'destination',destinations):undefined};
}

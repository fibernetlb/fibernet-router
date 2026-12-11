import type {ASNMatch} from './asnData';
export type AddressList={name:string,subnetCount?:number,subnets:string[],comment?:string,prefixComments?:Record<string,Record<string,string>>,disabled?:boolean};
export function addressListMembers(lists:AddressList[],names:string[]=[]){return names.flatMap(name=>{const list=lists.find(l=>l.name===name);if(!list)throw new Error('Address list not found: '+name);return list.disabled?[]:list.subnets})}

export type AddressListRename={from:string,to:string};
export function withAddressLists<T extends {addressLists?:AddressList[],sourceNATRules?:ASNMatch[],destinationNATRules?:ASNMatch[],policyRules?:ASNMatch[]}>(config:T,rows:AddressList[],rename?:AddressListRename):T{
 const names=new Set<string>();for(const row of rows){if(!row.name.trim()||row.name!==row.name.trim())throw Error('Enter an address-list name.');if(names.has(row.name))throw Error('An address list with this name already exists.');names.add(row.name)}
 const next={...config,addressLists:rows};
 if(!rename||rename.from===rename.to)return next;
 if(!config.addressLists?.some(row=>row.name===rename.from)||config.addressLists.some(row=>row.name===rename.to)||!names.has(rename.to)||names.has(rename.from))throw Error('Address lists changed. Reopen the list and try again.');
 const replace=<R extends ASNMatch>(row:R):R=>{const value={...row};for(const field of ['sourceAddressLists','destinationAddressLists','sourceExcludedAddressLists','destinationExcludedAddressLists'] as const){if(row[field]?.includes(rename.from))value[field]=row[field]!.map(name=>name===rename.from?rename.to:name)}return value};
 if(config.sourceNATRules)next.sourceNATRules=config.sourceNATRules.map(replace);
 if(config.destinationNATRules)next.destinationNATRules=config.destinationNATRules.map(replace);
 if(config.policyRules)next.policyRules=config.policyRules.map(replace);
 return next;
}

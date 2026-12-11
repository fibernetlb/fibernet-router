import React,{useState} from 'react';
import {formatPrefixes} from './notes';
import {checkedPrefixNotes} from './policyData';
import type {ASNMatch} from './asnData';
export const subnetExclusionHelp='Optional. Exclusions override static and ASN matches in this rule. Excluded traffic may match later rules or follow normal routing. Any source (0.0.0.0/0) requires a source exclusion. VRF replies use existing specific main-table client return routes. Existing connections retain their current NAT mapping. Add comments with # Description.';
export function SubnetExclusions({value,onChange,hideExplanation=false}:{value:ASNMatch,onChange:(patch:Partial<ASNMatch>)=>void,hideExplanation?:boolean}){
 const [sources,setSources]=useState(()=>formatPrefixes(value.sourceExcludedSubnets||[],value.prefixComments?.sourceExcludedSubnets));
 const [destinations,setDestinations]=useState(()=>formatPrefixes(value.destinationExcludedSubnets||[],value.prefixComments?.destinationExcludedSubnets));
 function change(e:React.ChangeEvent<HTMLTextAreaElement>,source:boolean){const text=e.target.value;(source?setSources:setDestinations)(text);try{const p=checkedPrefixNotes(text),field=source?'sourceExcludedSubnets':'destinationExcludedSubnets';e.target.setCustomValidity('');onChange({[field]:p.prefixes,prefixComments:{...value.prefixComments,[field]:p.comments}})}catch(error){e.target.setCustomValidity((error as Error).message)}}
 return <fieldset className="subnet-exclusions"><legend>Subnet exclusions</legend><div className="form-grid"><label className="field"><span>Excluded client source IPv4 subnets</span><textarea rows={3} placeholder="100.108.184.3/32 # Skip this client" value={sources} onChange={e=>change(e,true)}/></label><label className="field"><span>Excluded destination IPv4 subnets</span><textarea rows={3} placeholder="1.1.1.1/32 # Keep normal routing" value={destinations} onChange={e=>change(e,false)}/></label></div>{!hideExplanation&&<small>{subnetExclusionHelp}</small>}</fieldset>
}

import React,{useState} from 'react';

type Link={ifname:string,ifalias?:string};
export function InterfaceSelection({label,value,links,onChange,disabled=false}:{label:string,value:string[],links:Link[],onChange:(value:string[])=>void,disabled?:boolean}){
 const [find,setFind]=useState('');
 const options=[...links,...value.filter(name=>!links.some(l=>l.ifname===name)).map(ifname=>({ifname,ifalias:'Not currently present'}))];
 const matching=options.filter(l=>(l.ifname+' '+(l.ifalias||'')).toLowerCase().includes(find.toLowerCase()));
 return <fieldset className="interface-selection" disabled={disabled} style={{minWidth:0,border:'1px solid #ddd',borderRadius:6,padding:10}}><legend>{label} · {value.length} selected</legend><input type="search" aria-label={`Find ${label}`} placeholder="Find interface or name" value={find} onChange={e=>setFind(e.target.value)} style={{width:'100%',marginBottom:6}}/><div role="group" aria-label={label} style={{maxHeight:170,overflowY:'auto',overflowX:'hidden'}}>{matching.map(l=><label className="item-enabled" key={l.ifname} style={{display:'flex',gap:6,padding:'3px 0'}}><input type="checkbox" checked={value.includes(l.ifname)} onChange={e=>onChange(e.target.checked?[...value,l.ifname]:value.filter(name=>name!==l.ifname))}/><span title={l.ifalias?`${l.ifalias} (${l.ifname})`:l.ifname} style={{minWidth:0,overflow:'hidden',textOverflow:'ellipsis',whiteSpace:'nowrap'}}>{l.ifalias?`${l.ifalias} (${l.ifname})`:l.ifname}</span></label>)}{!matching.length&&<small>No matching interfaces</small>}</div></fieldset>
}

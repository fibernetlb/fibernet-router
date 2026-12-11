import React,{useEffect,useState} from 'react';
type Option={value:string,label:string};
type Props={value:string,onChange:React.ChangeEventHandler<HTMLSelectElement>,list?:string,required?:boolean,disabled?:boolean,readOnly?:boolean,placeholder?:string,autoFocus?:boolean,title?:string,id?:string,name?:string,className?:string,maxLength?:number,'aria-label'?:string,'aria-invalid'?:boolean|"true"|"false"};
export function InterfaceDropdown({value,onChange,list="interfaces",required=false,disabled=false,readOnly=false,placeholder,autoFocus,title,id,name,className,...rest}:Props){
 const [options,setOptions]=useState<Option[]>([]);
 useEffect(()=>{let previous='';const read=()=>{const rows=Array.from(document.getElementById(list)?.querySelectorAll('option')||[]).map(o=>({value:o.value,label:o.label||o.textContent||o.value}));const raw=JSON.stringify(rows);if(raw!==previous){previous=raw;setOptions(rows)}};read();const observer=new MutationObserver(read);observer.observe(document.documentElement,{subtree:true,childList:true,attributes:true,attributeFilter:['value','label']});return()=>observer.disconnect()},[list]);
 const {maxLength,...aria}=rest;
 return <select {...aria} value={value} onChange={onChange} required={required} disabled={disabled||readOnly} autoFocus={autoFocus} title={title} id={id} name={name} className={className} data-interface-dropdown={list}><option value="">{required?'Select interface':placeholder||'Automatic / any interface'}</option>{value&&!options.some(o=>o.value===value)&&<option value={value}>{value} (saved; not currently listed)</option>}{options.map(o=><option key={o.value} value={o.value}>{o.label===o.value?o.value:`${o.label} (${o.value})`}</option>)}</select>
}

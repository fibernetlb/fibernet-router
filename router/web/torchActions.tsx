import React,{createContext,useContext,useEffect,useRef,useState} from 'react';
import {Torch} from './torch';
export type TorchLaunch={title:string,interface?:string,address?:string,protocol?:string,ports?:string,scope?:{kind:'source-nat'|'policy'|'address-list'|'vrf-client',name:string}};
const TorchActionContext=createContext<(target:TorchLaunch)=>void>(()=>{});
export function TorchButton({target,disabled=false}:{target:TorchLaunch,disabled?:boolean}){const open=useContext(TorchActionContext);return <button type="button" className="small" disabled={disabled} aria-label={'Torch '+target.title} onClick={()=>open(target)}>Torch</button>}
export function TorchActionsProvider({links,children}:{links:{ifname:string,ifalias?:string,link_type?:string,linkinfo?:{info_kind?:string}}[],children:React.ReactNode}){
 const [target,setTarget]=useState<TorchLaunch|null>(null),[sequence,setSequence]=useState(0);const dialog=useRef<HTMLDialogElement>(null),trigger=useRef<HTMLElement|null>(null);
 useEffect(()=>{if(target&&!dialog.current?.open)dialog.current?.showModal();else if(!target&&dialog.current?.open){dialog.current.close();trigger.current?.focus()}},[target]);
 function open(next:TorchLaunch){trigger.current=document.activeElement as HTMLElement;setSequence(s=>s+1);setTarget(next)}
 return <TorchActionContext.Provider value={open}>{children}<dialog ref={dialog} className="add-dialog torch-action-dialog" aria-labelledby="torch-action-title" onCancel={e=>{e.preventDefault();setTarget(null)}}><header className="add-dialog-heading"><h2 id="torch-action-title">Torch · {target?.title}</h2><button type="button" aria-label="Close Torch popup" onClick={()=>setTarget(null)}>×</button></header><div className="add-dialog-body">{target&&<Torch key={sequence} links={links} initialTarget={target} onClose={()=>setTarget(null)}/>}</div></dialog></TorchActionContext.Provider>
}

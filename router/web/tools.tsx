import {Netwatch} from './netwatch';
import {Torch} from './torch';
import {PingTool} from './ping';
import React,{useState} from 'react';
export {torchRate} from './torchData';
type Link={ifname:string,ifalias?:string,link_type?:string};
export function Tools({links,readOnly=false}:{links:Link[],readOnly?:boolean}){
 const[tab,setTab]=useState(()=>{try{const saved=sessionStorage.getItem('natdeck.tools.tab');return saved&&['Ping','Torch','Netwatch'].includes(saved)?saved:'Ping'}catch{return 'Ping'}});
 function switchTab(next:string){setTab(next);try{sessionStorage.setItem('natdeck.tools.tab',next)}catch{}}
 return <div className="tools-page"><div className="tabs" role="tablist" aria-label="Network tools">{['Ping','Torch','Netwatch'].map(t=><button key={t} role="tab" aria-selected={tab===t} className={tab===t?'active':''} onClick={()=>switchTab(t)}>{t}</button>)}</div>{tab==='Netwatch'?<Netwatch links={links} readOnly={readOnly}/>:tab==='Ping'?<PingTool links={links}/>:<Torch links={links} onClose={()=>switchTab('Ping')}/>}</div>
}

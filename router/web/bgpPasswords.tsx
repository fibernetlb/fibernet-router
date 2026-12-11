import {DataTable} from './dataTable';
import React,{useEffect,useRef,useState} from 'react';
type PasswordRow={name:string,instance:string,address:string,password:string};
export function BGPPeerPasswords(){
 const [rows,setRows]=useState<PasswordRow[]|null>(null),[busy,setBusy]=useState(false),[error,setError]=useState('');const request=useRef<AbortController|null>(null);
 useEffect(()=>()=>request.current?.abort(),[]);
 useEffect(()=>{if(!rows)return;const timer=setTimeout(()=>setRows(null),60000);return()=>clearTimeout(timer)},[rows]);
 async function reveal(){setBusy(true);setError('');const controller=new AbortController();request.current=controller;try{const r=await fetch('/api/bgp/passwords',{method:'POST',credentials:'same-origin',headers:{'Content-Type':'application/json'},body:'{}',signal:controller.signal});const value=await r.json();if(!r.ok)throw new Error(value.error||'Password request failed');setRows(value)}catch(e){if(!controller.signal.aborted)setError((e as Error).message)}finally{setBusy(false)}}
 return <section className="panel compact-panel"><header className="panel-heading"><div><h2>BGP authentication passwords</h2><p>Saved peer passwords. Hidden by default; revealed values hide after 60 seconds.</p></div>{rows?<button onClick={()=>setRows(null)}>Hide BGP passwords</button>:<button disabled={busy} onClick={()=>void reveal()}>{busy?'Loading…':'Show BGP passwords'}</button>}</header>{error&&<p role="alert" className="notice error">{error}</p>}{rows&&<div className="table-wrap"><DataTable className="compact-grid"><thead><tr><th>Name</th><th>Peer</th><th>Instance</th><th>Password</th></tr></thead><tbody>{rows.map(r=><tr key={r.instance+'/'+r.address}><td>{r.name||'—'}</td><td><code>{r.address}</code></td><td>{r.instance||'Default'}</td><td><code>{r.password||'Not set'}</code></td></tr>)}</tbody></DataTable></div>}</section>
}

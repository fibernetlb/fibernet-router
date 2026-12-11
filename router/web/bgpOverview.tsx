import React,{useEffect,useState} from 'react';
import {DataTable} from './dataTable';
import {bgpLivePeers} from './bgpStatus';
type Peer={name?:string,address:string,instance?:string,remoteAs:number,disabled?:boolean};
type Status={at:string,error?:string,summary?:unknown,config:{enabled:boolean,defaultDisabled?:boolean,instances?:{name:string,vrf?:string,disabled?:boolean}[],neighbors:Peer[]}};
type Live=ReturnType<typeof bgpLivePeers>[number];
type Row={key:string,name:string,address:string,instance:string,vrf:string,disabled:boolean,unmanaged:boolean,live?:Live};
export function overviewBGPRows(data:Status):Row[]{
 const rows:Row[]=data.config.neighbors.map(p=>{const instance=data.config.instances?.find(i=>i.name===p.instance);return {key:(p.instance||'')+'/'+p.address,name:p.name||'',address:p.address,instance:p.instance||'Default',vrf:instance?.vrf||'default',disabled:!data.config.enabled||!!p.disabled||(p.instance?!!instance?.disabled:!!data.config.defaultDisabled),unmanaged:false}});
 for(const peer of bgpLivePeers(data.summary)){const candidates=rows.filter(r=>r.address===peer.address&&r.vrf===peer.vrf),target=candidates.find(r=>!r.disabled)||candidates[0];if(target)target.live=peer;else rows.push({key:'live/'+peer.vrf+'/'+peer.address,name:'',address:peer.address,instance:'Unmanaged',vrf:peer.vrf,disabled:false,unmanaged:true,live:peer})}
 return rows;
}
export function BGPOverview({live,onOpen}:{live:boolean,onOpen:()=>void}){
 const [data,setData]=useState<Status|null>(null),[error,setError]=useState(''),[refresh,setRefresh]=useState(0),[showDisabled,setShowDisabled]=useState(false);
 useEffect(()=>{const controller=new AbortController();let active=true;let timer:ReturnType<typeof setTimeout>|undefined;
  async function load(){try{const response=await fetch('/api/tools/bgp',{credentials:'same-origin',signal:controller.signal});const value=await response.json();if(!response.ok)throw new Error(value.error||'BGP status unavailable');if(active){setData(value);setError(value.error||'')}}catch(e){if(active&&!controller.signal.aborted)setError((e as Error).message)}finally{if(active&&live)timer=setTimeout(()=>void load(),5000)}}
  void load();return()=>{active=false;controller.abort();clearTimeout(timer)}
 },[live,refresh]);
 const rows=data?overviewBGPRows(data):[],sessions=bgpLivePeers(data?.summary),established=sessions.filter(p=>p.state==='Established').length,pending=rows.filter(r=>(!r.disabled||r.live)&&r.live?.state!=='Established').length,disabled=rows.filter(r=>r.disabled&&!r.unmanaged).length,visible=rows.filter(r=>showDisabled||!r.disabled||r.live);
 const toolbar=<><h2>BGP status</h2><small className="bgp-inline-updated">{data?`Updated ${new Date(data.at).toLocaleTimeString()} · ${live?'Live 5s':'Live paused'}`:'Collecting BGP sessions…'}</small><div className="bgp-inline-actions"><button onClick={()=>setRefresh(v=>v+1)}>Refresh BGP</button><button onClick={onOpen}>BGP settings</button></div><div className="overview-bgp-counts"><span>Global BGP <strong data-item-state={data&&!data.config.enabled?'disabled':undefined}>{data?(data.config.enabled?'Enabled':'Disabled'):'—'}</strong></span><span>Established <strong className="bgp-established-count">{data&&!error?established:'—'}</strong></span><span>Pending / down <strong>{data&&!error?pending:'—'}</strong></span><span>Saved disabled <strong>{data?disabled:'—'}</strong></span>{disabled>0&&<label><input type="checkbox" checked={showDisabled} onChange={e=>setShowDisabled(e.target.checked)}/>Show disabled peers</label>}</div></>;
 return <section className="panel resource-card resource-bgp">{visible.length===0&&<div className="bgp-empty-toolbar">{toolbar}</div>}
 {error&&<p role="alert" className="notice error">{error}</p>}
 {visible.length>0?<div className="table-wrap"><DataTable aria-label="Overview BGP sessions" toolbarPrefix={toolbar}><thead><tr><th>Name / peer</th><th>Instance / VRF</th><th>State</th><th>Uptime</th><th>Prefixes RX</th><th>Prefixes TX</th></tr></thead><tbody>{visible.map(r=><tr key={r.key} data-disabled={r.disabled}><td>{r.name&&<strong>{r.name} </strong>}<code>{r.address}</code></td><td>{r.instance}<small className="tools-subline">{r.vrf==='default'?'Main table':r.vrf}</small></td><td><span className={`pill ${r.disabled&&r.live?'bgp-warning':r.live?.state==='Established'?'bgp-up':''}`}>{r.live?(r.disabled?'Saved disabled / ':'')+(r.live.state||'Unknown'):error?'Unavailable':r.disabled?'Disabled':'Not reported'}</span></td><td>{r.live?.peerUptime||'—'}</td><td>{r.live?.pfxRcd?.toLocaleString()??'—'}</td><td>{r.live?.pfxSnt?.toLocaleString()??'—'}</td></tr>)}</tbody></DataTable></div>:data?<p className="resource-empty">{disabled?'No enabled or live BGP peers. Select “Show disabled peers” to see saved peers.':'No configured or live BGP peers.'}</p>:null}
 </section>
}

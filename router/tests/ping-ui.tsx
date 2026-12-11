import React,{useState}from'react';import{createRoot}from'react-dom/client';import{Tools}from'../web/tools';
const w=window as any;w.__requests=[];w.__aborts=0;w.__reject=false;w.__active=null;
window.fetch=async(input,options)=>{const url=new URL(String(input),'http://fixture'),body=options?.body?JSON.parse(String(options.body)):null;w.__requests.push({path:url.pathname,body});
 if(url.pathname==='/api/tools/ping/stream'){
  if(w.__reject)return new Response(JSON.stringify({error:'another ping is running; stop it first'}),{status:429});
  const encoder=new TextEncoder();let controller:ReadableStreamDefaultController<Uint8Array>;
  const stream=new ReadableStream<Uint8Array>({start(c){controller=c;w.__active=c;c.enqueue(encoder.encode(JSON.stringify({event:'start',resolvedTarget:body.target,intervalMs:body.intervalMs})+'\n'))}});
  options?.signal?.addEventListener('abort',()=>{w.__aborts++;if(w.__active===controller)w.__active=null;try{controller.error(new DOMException('Aborted','AbortError'))}catch{}},{once:true});
  w.__send=(events:any[])=>controller.enqueue(encoder.encode(events.map(e=>JSON.stringify(e)).join('\n')+'\n'));w.__end=()=>controller.close();
  return new Response(stream,{headers:{'Content-Type':'application/x-ndjson'}})
 }
 return new Response(JSON.stringify({monitors:[],readOnly:false,storageError:''}))
};
function Fixture(){const[shown,setShown]=useState(true);return <main className="compact-console reference-console"><button onClick={()=>setShown(!shown)}>{shown?'Leave tools':'Open tools'}</button>{shown&&<Tools links={[{ifname:'eth0',ifalias:'Provider'},{ifname:'lo'}]}/>}</main>}
createRoot(document.getElementById('root')!).render(<Fixture/>);

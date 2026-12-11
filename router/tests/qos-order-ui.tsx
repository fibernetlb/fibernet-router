import React from 'react';
import {createRoot} from 'react-dom/client';
import {SmartProfile} from '../web/qosSmart';
const w=window as any;w.__saves=[];w.__fail=false;
let config={enabled:true,provider:'wan0',client:'lan0',wireOSReturns:[],purchasedMbps:200,shaperMbps:195,rules:[{name:'Broad',priority:5,sourceStaticSubnets:['100.100.0.0/16']},{name:'Specific',priority:0,sourceStaticSubnets:['100.100.100.0/22']},{name:'Disabled',disabled:true,priority:7,protocol:'icmp'}]};
window.fetch=async(url,options)=>{let value:any;
 if(String(url).includes('/traffic'))value={revision:'traffic',rules:[],normal:{id:'normal',active:false},at:Date.now()/1000,graphs:[]};
 else {if(options?.method==='POST'){if(w.__fail)return new Response(JSON.stringify({error:'QoS changed; refresh'}),{status:409});const body=JSON.parse(String(options.body));w.__saves.push(body.config);config=body.config}value={config,revision:'r'+w.__saves.length,trafficRevision:'traffic',runtimeError:'',queueStats:'',readOnly:false}}
 return new Response(JSON.stringify(value),{headers:{'Content-Type':'application/json'}})
};
createRoot(document.getElementById('root')!).render(<main className="compact-console reference-console"><SmartProfile links={[{ifname:'wan0'},{ifname:'lan0'}]} readOnly={false} pending={false}/></main>);

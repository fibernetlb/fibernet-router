import type {Route} from './settingsLists';
import type {VRFClient} from './vrf';

type ReturnConfig={routes:Route[],vrfClients?:VRFClient[]};
function network(value:string):[number,number]|null{
 const [ip,bits,...extra]=value.split('/'),octets=ip.split('.').map(Number),prefix=Number(bits);
 if(extra.length||bits===undefined||octets.length!==4||octets.some(n=>!Number.isInteger(n)||n<0||n>255)||!Number.isInteger(prefix)||prefix<0||prefix>32)return null;
 const address=octets.reduce((a,b)=>a*256+b,0),size=2**(32-prefix);
 return address%size===0?[address,address+size-1]:null;
}
function within(child:string,parent:string){const c=network(child),p=network(parent);return !!c&&!!p&&c[0]>=p[0]&&c[1]<=p[1]}

// A client path has one return gateway for all its source networks. Changing
// one of its return routes must update the complete group, including more
// specific routes which would otherwise keep sending replies to the old hop.
export function withClientReturnNextHop<T extends ReturnConfig>(base:T,index:number,next:Route){
 const old=base.routes[index];if(!old)throw Error('This route is no longer available. Reload configuration.');
 const config={...base,routes:base.routes.map(r=>({...r})),vrfClients:base.vrfClients?.map(p=>({...p,sources:[...p.sources]}))} as T;
 config.routes[index]={...next};
 const routeIndexes=new Set<number>(),clientIndexes=new Set<number>();
 if(old.gateway!==next.gateway&&next.gateway.trim()&&!old.disabled&&!next.disabled&&!old.vrf&&!next.vrf&&old.destination===next.destination&&old.interface===next.interface){
  routeIndexes.add(index);
  let changed=true;
  while(changed){
   changed=false;
   (base.vrfClients||[]).forEach((p,i)=>{
    if(clientIndexes.has(i)||p.gateway!==old.gateway||p.ingress!==old.interface)return;
    if(![...routeIndexes].some(j=>p.sources.includes(base.routes[j].destination)))return;
    clientIndexes.add(i);changed=true;config.vrfClients![i].gateway=next.gateway;
    base.routes.forEach((r,j)=>{
     if(!r.vrf&&r.gateway===old.gateway&&r.interface===old.interface&&p.sources.some(source=>within(r.destination,source))){
      routeIndexes.add(j);config.routes[j].gateway=next.gateway;
     }
    });
   });
  }
 }
 return {config,clients:[...clientIndexes].map(i=>base.vrfClients![i].name),routes:clientIndexes.size?[...routeIndexes].map(i=>base.routes[i].destination):[]};
}

import {useEffect,useRef} from 'react';
import {dashboardBuild} from './dashboardBuild';

export function useDashboardReload(blocked:boolean){
 const busy=useRef(blocked);busy.current=blocked;
 useEffect(()=>{
  let active=true,inFlight=false,reloading=false;
  const controller=new AbortController();
  async function check(){
   if(!active||document.hidden||inFlight||reloading)return;
   inFlight=true;
   try{
    const response=await fetch('/dashboard-version.json',{cache:'no-store',credentials:'same-origin',signal:controller.signal});
    if(!response.ok)return;
    const value=await response.json();
    if(active&&/^[a-f0-9]{64}$/.test(value.version)&&value.version!==dashboardBuild&&!busy.current&&!document.querySelector('dialog[open]')){
     reloading=true;window.location.reload();
    }
   }catch{/* A service restart or network outage is not a logout. */}finally{inFlight=false}
  }
  void check();const timer=setInterval(()=>void check(),15000);
  const visible=()=>void check();document.addEventListener('visibilitychange',visible);
  return()=>{active=false;controller.abort();clearInterval(timer);document.removeEventListener('visibilitychange',visible)};
 },[]);
}

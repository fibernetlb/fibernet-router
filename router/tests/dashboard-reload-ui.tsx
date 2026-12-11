import React,{useState} from 'react';
import {createRoot} from 'react-dom/client';
import {useDashboardReload} from '../web/dashboardReload';
import {dashboardBuild} from '../web/dashboardBuild';
const w=window as any;
const count=Number(sessionStorage.getItem('reloadCount')||0)+1;sessionStorage.setItem('reloadCount',String(count));
w.__version=dashboardBuild;w.__requests=0;w.__fail=false;
window.fetch=async()=>{w.__requests++;if(w.__fail)throw Error('restarting');return new Response(JSON.stringify({version:w.__version}))};
const nativeInterval=window.setInterval.bind(window);
window.setInterval=((fn:any,ms:number)=>{if(ms===15000){w.__tick=fn;return 123}return nativeInterval(fn,ms)}) as any;
function Fixture(){const [blocked,setBlocked]=useState(false);w.__setBlocked=setBlocked;useDashboardReload(blocked);return <main><p id="ready">Ready {count}</p><dialog><p>Unsaved popup</p></dialog></main>}
createRoot(document.getElementById('root')!).render(<Fixture/>);

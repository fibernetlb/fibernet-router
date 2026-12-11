import {EditorBody} from '../web/editorTabs';
import React,{useState,useRef,useEffect} from 'react';
import {createRoot} from 'react-dom/client';
import {DataTable} from '../web/dataTable';
import {useDialogWindows} from '../web/dialogWindows';
import {InterfaceStatePopup} from '../web/interfaceStatePopup';
import {SourceNAT} from '../web/sourceNat';
function SampleTable(){return <DataTable aria-label="Popup responsive demo"><thead><tr><th>Name</th><th>Rate</th><th>Actions</th></tr></thead><tbody><tr><td>Dedicated provider interface</td><td>10 Gbps</td><td><button>Edit</button></td></tr></tbody></DataTable>}
function Fixture(){
 useDialogWindows();const [size,setSize]=useState('100%'),[popup,setPopup]=useState(''),[saved,setSaved]=useState('');
 const tablePopup=useRef<HTMLDialogElement>(null);useEffect(()=>{if(popup==='table')tablePopup.current?.showModal()},[popup]);
 return <div className="compact-console" style={{padding:24}}>
 <button id="narrow" onClick={()=>setSize('560px')}>Narrow container</button><button id="wide" onClick={()=>setSize('100%')}>Full container</button>
 <button id="port" onClick={()=>setPopup('port')}>Edit Ethernet</button><button id="protected" onClick={()=>setPopup('protected')}>Edit management</button><output id="saved">{saved}</output>
 <button id="table-popup" onClick={()=>setPopup('table')}>Table popup</button>
 <div id="responsive-container" style={{width:size,maxWidth:'100%',minWidth:0}}><DataTable aria-label="Responsive demo"><thead><tr><th>Name</th><th>Value</th><th>Actions</th></tr></thead><tbody><tr><td>A substantially longer interface label</td><td>100</td><td><button>Edit</button><button>Torch</button></td></tr></tbody></DataTable></div>
 <DataTable aria-label="Dense demo"><thead><tr>{Array.from({length:20},(_,i)=><th key={i}>Column {i}</th>)}</tr></thead><tbody><tr>{Array.from({length:20},(_,i)=><td key={i}>Value {i}</td>)}</tr></tbody></DataTable>
 {popup==='table'?<dialog id="table-window" className="add-dialog" ref={tablePopup} style={{width:760,height:420}}><form><header className="add-dialog-heading"><h2>Resizable table</h2><button type="button" id="close-table" onClick={()=>setPopup('')}>×</button></header><EditorBody ><SampleTable/></EditorBody></form></dialog>:popup&&<InterfaceStatePopup name={popup==='protected'?'enp130s0f1':'enp130s0f0'} disabled={false} canAssignVRF protectedLink={popup==='protected'} vrfs={[{name:'vrf-nova'}]} onClose={()=>setPopup('')} onSave={(disabled,vrf)=>{setSaved(JSON.stringify({disabled,vrf}));setPopup('')}}/>}
 <SourceNAT rules={[]} links={[{ifname:'lan0'},{ifname:'enp130s0f0'},{ifname:'eth0.20'}]} ports={[{name:'enp130s0f0',vrf:'vrf-nova'}]} vlans={[{name:'eth0.20',vrf:'vrf-other'}]} vrfs={[{name:'vrf-nova',table:1103}]} busy={false} readOnly={false} onCommit={async()=>{}} onRouting={()=>{}}/>
 </div>
}
createRoot(document.getElementById('root')!).render(<Fixture/>);

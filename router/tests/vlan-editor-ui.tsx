import {EditorBody} from '../web/editorTabs';
import React,{useEffect,useRef,useState} from 'react';
import {createRoot} from 'react-dom/client';
import {VLANFields} from '../web/vlanFields';
import {patchVLAN} from '../web/vlanForm';
import {useDialogWindows} from '../web/dialogWindows';
import type {VLAN} from '../web/settingsLists';
function Fixture(){useDialogWindows();const popup=useRef<HTMLDialogElement>(null),[open,setOpen]=useState(false),[saved,setSaved]=useState(''),[draft,setDraft]=useState<VLAN>({name:'enp130s0f1.2746',parent:'enp130s0f1',id:2746,autoInterface:true,label:'Farahnet Real',vrf:'vrf-farahnet'});useEffect(()=>{if(open)popup.current?.showModal()},[open]);return <div className="compact-console" style={{padding:24}}><button id="edit-vlan" onClick={()=>setOpen(true)}>Edit existing VLAN</button><output id="saved-vlan">{saved}</output>{open&&<dialog ref={popup} className="add-dialog"><form onSubmit={e=>{e.preventDefault();setSaved(JSON.stringify(draft));setOpen(false)}}><header className="add-dialog-heading"><h2>Edit VLAN</h2></header><EditorBody ><VLANFields v={draft} existing vrfs={[{name:'vrf-farahnet'}]} links={[{ifindex:2,ifname:'enp130s0f0',link_type:'ether',flags:['UP']},{ifindex:3,ifname:'enp130s0f1',link_type:'ether',flags:['UP']},{ifindex:4,ifname:'vrf-farahnet',link_type:'ether',linkinfo:{info_kind:'vrf'}}]} physicalNames={[]} onChange={patch=>setDraft(v=>patchVLAN(v,patch))}/></EditorBody><footer className="add-dialog-actions"><button id="save-vlan">Save to draft</button></footer></form></dialog>}</div>}
createRoot(document.getElementById('root')!).render(<Fixture/>);

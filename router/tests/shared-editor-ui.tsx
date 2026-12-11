import React,{useEffect,useRef,useState} from 'react';
import {createRoot} from 'react-dom/client';
import {EditorBody} from '../web/editorTabs';
import {CommentField} from '../web/notesInputs';
import {HelpField} from '../web/helpTip';
import {PopupStateControl} from '../web/popupState';
import {useDialogWindows} from '../web/dialogWindows';
import {SourceNAT,type SourceNATRule} from '../web/sourceNat';
import {BGPInstancesPanel,type BGPInstance} from '../web/bgpInstances';
import {AddressListsContext} from '../web/addressListBindings';
import {useAppearance} from '../web/appearance';
function Fixture(){useDialogWindows();useAppearance();const [open,setOpen]=useState(false),popup=useRef<HTMLDialogElement>(null),[saved,setSaved]=useState(''),[draft,setDraft]=useState({name:'',gateway:'',password:'',comment:'',disabled:false}),[sourceSaved,setSourceSaved]=useState(''),[bgpSaved,setBGPSaved]=useState('');
 const [rules,setRules]=useState<SourceNATRule[]>([{name:'Client Internet',sources:['100.100.60.0/22'],destinations:['0.0.0.0/0'],ingress:'lan0',egress:['wan0'],publicIP:'95.214.213.100',routingVRF:'vrf-farahnet',routingPriority:3,comment:'Keep me',sourceExcludedSubnets:['100.100.60.99/32']}]),[instances,setInstances]=useState<BGPInstance[]>([{name:'OGERO',asn:42020,routerId:'95.214.212.100',vrf:'vrf-ogero',networks:[],comment:'Peer note'}]);
 useEffect(()=>{if(open)popup.current?.showModal()},[open]);return <AddressListsContext.Provider value={[{name:'Clients',subnets:['100.100.60.0/22']},{name:'Providers',subnets:['0.0.0.0/0']}]}><div className="compact-console reference-console" style={{padding:16,height:'100vh',overflow:'auto'}}><button id="open-generic" onClick={()=>setOpen(true)}>Edit generic</button><output id="generic-saved">{saved}</output><output id="source-saved">{sourceSaved}</output><output id="bgp-saved">{bgpSaved}</output>
 <SourceNAT rules={rules} links={[{ifname:'lan0'},{ifname:'wan0'}]} vrfs={[{name:'vrf-farahnet',table:1102}]} ports={[{name:'wan0',vrf:'vrf-farahnet'}]} busy={false} readOnly={false} onCommit={async rows=>{setRules(rows);setSourceSaved(JSON.stringify(rows))}} onRouting={()=>{}}/>
 <BGPInstancesPanel items={instances} peers={[]} vrfs={['vrf-ogero']} busy={false} onCommit={async rows=>{setInstances(rows);setBGPSaved(JSON.stringify(rows))}} onChange={setInstances}/>
 {open&&<dialog ref={popup} className="add-dialog"><form onSubmit={event=>{event.preventDefault();setSaved(JSON.stringify(draft));popup.current?.close();setOpen(false)}}><header className="add-dialog-heading"><h2>Edit generic</h2><button type="button" aria-label="Close generic" onClick={()=>{popup.current?.close();setOpen(false)}}>×</button></header><EditorBody><div className="form-grid"><label className="field"><span>Name</span><input aria-label="Generic name" required value={draft.name} onChange={event=>setDraft({...draft,name:event.target.value})}/></label><HelpField label="Gateway" help="Gateway for this example"><input aria-label="Generic gateway" required value={draft.gateway} onChange={event=>setDraft({...draft,gateway:event.target.value})}/></HelpField><HelpField label="Authentication password" help="Example field"><input aria-label="Generic password" value={draft.password} onChange={event=>setDraft({...draft,password:event.target.value})}/></HelpField><PopupStateControl disabled={draft.disabled} onChange={disabled=>setDraft({...draft,disabled})}/></div><CommentField value={draft.comment} onChange={comment=>setDraft({...draft,comment})}/></EditorBody><footer className="add-dialog-actions"><button type="submit">Save generic</button></footer></form></dialog>}
 </div></AddressListsContext.Provider>}
createRoot(document.getElementById('root')!).render(<Fixture/>);

import React,{useState} from 'react';
import {createRoot} from 'react-dom/client';
import {DataTable} from '../web/dataTable';
import {PolicyTableFields} from '../web/policy';
function Fixture(){const [table,setTable]=useState({id:120,name:'Upload',gateway:'192.168.20.6',interface:'enp130s0f1.1120',metric:100,force:false});return <div className="compact-console" style={{padding:20}}><section id="force-editor"><PolicyTableFields value={table} onChange={p=>setTable({...table,...p})}/><output id="table-value">{JSON.stringify(table)}</output></section><div className="compact-table-scroll"><DataTable aria-label="Sticky header fixture"><thead><tr><th>Name</th><th>Subnet</th><th>Priority</th></tr></thead><tbody>{Array.from({length:100},(_,i)=><tr key={i}><th>Rule {i+1}</th><td>100.100.{i}.0/24</td><td>{i+1}</td></tr>)}</tbody></DataTable></div></div>}
createRoot(document.getElementById('root')!).render(<Fixture/>);

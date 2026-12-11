import {automaticVLANInterface} from './view';
export type VlanForm={name:string,parent:string,id:number,label?:string,autoInterface?:boolean,disabled?:boolean};
export const draftKey='natdeck.vlan-editor-draft';
export function freshVLAN():VlanForm{const parent='enp130s0f1';return {parent,id:10,name:automaticVLANInterface(parent,10),label:'',autoInterface:true,disabled:false}}
export function patchVLAN(v:VlanForm,patch:Partial<VlanForm>):VlanForm{const next={...v,...patch};if(next.autoInterface)next.name=automaticVLANInterface(next.parent,next.id);return next}
export function readVLANDraft():VlanForm{try{const value=JSON.parse(window.sessionStorage.getItem(draftKey)||'null');if(value&&typeof value.parent==='string'&&typeof value.name==='string'&&Number.isInteger(value.id))return patchVLAN(freshVLAN(),{parent:value.parent.slice(0,15),name:value.name.slice(0,15),id:value.id,label:typeof value.label==='string'?value.label.slice(0,64):'',autoInterface:value.autoInterface!==false,disabled:value.disabled===true})}catch{}return freshVLAN()}
export function saveVLANDraft(v:VlanForm){try{window.sessionStorage.setItem(draftKey,JSON.stringify(v))}catch{}}
export function clearVLANDraft(){try{window.sessionStorage.removeItem(draftKey)}catch{}}

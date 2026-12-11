import React,{useEffect,useId,useRef,useState} from 'react';
import {flushSync} from 'react-dom';
import {CommentField} from './notesInputs';
import {PopupStateControl} from './popupState';
import {ASNInputs} from './asnInputs';
import {SubnetExclusions} from './subnetExclusions';
import {AddressListBindings} from './addressListBindings';
export type EditorTab='General'|'Matching'|'Action'|'Advanced'|'Comment';
const order:EditorTab[]=['General','Matching','Action','Advanced','Comment'];
type Sections=Partial<Record<EditorTab,React.ReactNode>>;
function caption(value:React.ReactNode):string{return React.Children.toArray(value).map(node=>typeof node==='string'?node:React.isValidElement<{children?:React.ReactNode}>(node)?caption(node.props.children):'').join(' ')}
function fieldTab(node:React.ReactElement<any>):EditorTab|null{
 const label=String(node.props.label||'');
 if(node.type===CommentField)return 'Comment';
 if(node.type===PopupStateControl||node.props.className==='popup-item-state')return 'Action';
 if(node.type===ASNInputs||node.type===SubnetExclusions||node.type===AddressListBindings)return 'Advanced';
 if(/script|action|gateway|next hop|routing context|update source/i.test(label))return 'Action';
 if(/password|authentication|community|communities|allowed .*prefix|multihop|prepend|maximum|timeout|retries|threshold/i.test(label))return 'Advanced';
 if(node.type==='details')return /advanced|exclusion|asn|address list/i.test(caption(node.props.children))?'Advanced':'General';
 if(node.type==='label'||node.type==='form')return 'General';
 if(typeof node.type==='function')return 'General';
 return null;
}
function groupFields(children:React.ReactNode):Sections{
 const groups:Record<EditorTab,React.ReactNode[]>={General:[],Matching:[],Action:[],Advanced:[],Comment:[]};
 function visit(child:React.ReactNode,path:string):Sections{
  if(child===null||child===undefined||typeof child==='boolean')return {};
  if(!React.isValidElement<any>(child))return {General:child};
  const element=child as React.ReactElement<any>,assigned=fieldTab(element);if(assigned)return {[assigned]:React.cloneElement(child,{key:child.key||path})};
  if(!element.props.children)return {General:React.cloneElement(child,{key:child.key||path})};
  const rows:Record<EditorTab,React.ReactNode[]>={General:[],Matching:[],Action:[],Advanced:[],Comment:[]};
  React.Children.forEach(element.props.children,(nested,i)=>{const parts=visit(nested,path+'.'+i);for(const name of order)if(parts[name]!==undefined)rows[name].push(parts[name])});
  const result:Sections={};for(const name of order)if(rows[name].length)result[name]=React.cloneElement(child,{key:child.key||path,...(element.props.id&&name!=='General'?{id:element.props.id+'-'+name.toLowerCase()}: {})},rows[name]);return result;
 }
 React.Children.forEach(children,(child,i)=>{const parts=visit(child,String(i));for(const name of order)if(parts[name]!==undefined)groups[name].push(parts[name])});return groups;
}
export function EditorTabs({children,sections}:{children?:React.ReactNode,sections?:Sections}){
 const [selected,setSelected]=useState<EditorTab>('General'),[validation,setValidation]=useState(''),root=useRef<HTMLDivElement>(null),id=useId();
 const nodes=React.Children.toArray(children),messages=nodes.filter(node=>React.isValidElement(node)&&(node as React.ReactElement<any>).props.role==='alert'),fields=nodes.filter(node=>!messages.includes(node));
 const groups=sections||groupFields(fields),tabs=order.filter(name=>name==='General'||React.Children.count(groups[name])>0),active=tabs.includes(selected)?selected:'General';
 useEffect(()=>{const form=root.current?.closest('form'),dialog=root.current?.closest('dialog');let first=false;
  const invalid=(event:Event)=>{const input=event.target as HTMLInputElement;if(!root.current?.contains(input))return;event.preventDefault();if(first)return;first=true;queueMicrotask(()=>{first=false});const panel=input.closest<HTMLElement>('[data-editor-tab]');flushSync(()=>{setSelected((panel?.dataset.editorTab as EditorTab)||'General');setValidation(input.validationMessage)});requestAnimationFrame(()=>input.focus())};
  const clear=()=>setValidation(''),reset=()=>{setSelected('General');setValidation('')};form?.addEventListener('invalid',invalid,true);form?.addEventListener('input',clear);dialog?.addEventListener('close',reset);return()=>{form?.removeEventListener('invalid',invalid,true);form?.removeEventListener('input',clear);dialog?.removeEventListener('close',reset)};
 },[]);
 return <div ref={root} className="editor-tabs-layout"><div className="router-dialog-tabs" role="tablist" aria-label="Edit settings">{tabs.map((name,index)=><button key={name} type="button" id={id+'-'+name} role="tab" aria-selected={active===name} aria-controls={id+'-panel-'+name} tabIndex={active===name?0:-1} onClick={()=>{setSelected(name);setValidation('')}} onKeyDown={event=>{const step=event.key==='ArrowRight'?1:event.key==='ArrowLeft'?-1:0;if(!step&&event.key!=='Home'&&event.key!=='End')return;event.preventDefault();const next=event.key==='Home'?0:event.key==='End'?tabs.length-1:(index+step+tabs.length)%tabs.length;setSelected(tabs[next]);(event.currentTarget.parentElement?.children[next] as HTMLElement)?.focus()}}>{name}</button>)}</div>{messages}{validation&&<p role="alert" className="notice error">{validation}</p>}{order.map(name=><section key={name} id={id+'-panel-'+name} role="tabpanel" aria-labelledby={id+'-'+name} data-editor-tab={name} className={'editor-fields editor-fields-'+name.toLowerCase()} hidden={active!==name}>{groups[name]}</section>)}</div>;
}
export function EditorBody({children,...props}:React.HTMLAttributes<HTMLDivElement>){return <div {...props} className={'add-dialog-body '+(props.className||'')}><EditorTabs>{children}</EditorTabs></div>}

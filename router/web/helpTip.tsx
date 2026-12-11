import React,{useEffect,useId,useLayoutEffect,useRef,useState} from 'react';
import {createPortal} from 'react-dom';

export function HelpTip({label,children}:{label:string,children:React.ReactNode}){
 const [open,setOpen]=useState(false),id=useId(),trigger=useRef<HTMLButtonElement>(null),panel=useRef<HTMLDivElement>(null);
 useLayoutEffect(()=>{
  if(!open||!panel.current||!trigger.current)return;
  const node=panel.current;
  if(typeof node.showPopover==='function')node.showPopover();else node.dataset.fallbackOpen='true';
  const position=()=>{if(!trigger.current||!panel.current)return;const anchor=trigger.current.getBoundingClientRect();node.style.width=Math.min(360,Math.max(160,window.innerWidth-24))+'px';const box=node.getBoundingClientRect(),left=Math.max(12,Math.min(anchor.left,window.innerWidth-box.width-12));const below=anchor.bottom+8,top=below+box.height<=window.innerHeight-12?below:Math.max(12,anchor.top-box.height-8);Object.assign(node.style,{left:left+'px',top:top+'px'})};
  position();window.addEventListener('resize',position);window.addEventListener('scroll',position,true);return()=>{window.removeEventListener('resize',position);window.removeEventListener('scroll',position,true)};
 },[open]);
 useEffect(()=>{
  if(!open)return;
  const outside=(event:PointerEvent)=>{const node=event.target as Node;if(!trigger.current?.contains(node)&&!panel.current?.contains(node))setOpen(false)};
  const escape=(event:KeyboardEvent)=>{if(event.key==='Escape'){event.preventDefault();event.stopPropagation();setOpen(false);trigger.current?.focus()}};
  document.addEventListener('pointerdown',outside,true);document.addEventListener('keydown',escape,true);return()=>{document.removeEventListener('pointerdown',outside,true);document.removeEventListener('keydown',escape,true)};
 },[open]);
 return <><button ref={trigger} type="button" className="settings-help-trigger" aria-label={'Help: '+label} aria-expanded={open} aria-controls={open?id:undefined} onClick={event=>{event.preventDefault();event.stopPropagation();setOpen(value=>!value)}}>!</button>{open&&typeof document!=='undefined'&&createPortal(<div ref={panel} id={id} popover="manual" role="note" className="settings-help-popover"><strong>{label}</strong><div>{children}</div></div>,trigger.current?.closest('dialog')||document.body)}</>;
}

export function HelpField({label,help,children}:{label:string,help:React.ReactNode,children:React.ReactElement<any>}){
 const generated=useId(),id=children.props.id||generated;
 return <div className="field"><div className="settings-field-title"><label htmlFor={id}>{label}</label><HelpTip label={label}>{help}</HelpTip></div>{React.cloneElement(children,{id})}</div>;
}

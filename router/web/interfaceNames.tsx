import React,{createContext,useContext,useMemo} from 'react';
type Link={ifname:string,ifalias?:string};
type VLAN={name:string,label?:string};
type RuntimeAddress={ifname:string,addr_info?:{local?:string}[]};
type Address={interface:string,cidr:string};
type Resolver=(text:string,allowLocalIP?:boolean)=>string;
export function makeInterfaceResolver(links:Link[],vlans:VLAN[],addresses:RuntimeAddress[]=[],managed:Address[]=[]):Resolver{
 const names=new Map<string,string>();for(const l of links)names.set(l.ifname,l.ifalias?.trim()||'');
 for(const v of vlans)names.set(v.name,v.label?.trim()||names.get(v.name)||'');
 names.set('lo',names.get('lo')||'Loopback');
 const byIP=new Map<string,Set<string>>();
 const register=(ip:string,name:string)=>{if(!byIP.has(ip))byIP.set(ip,new Set());byIP.get(ip)!.add(name);if(!names.has(name))names.set(name,'')};
 for(const a of addresses)for(const ip of a.addr_info||[])if(ip.local)register(ip.local,a.ifname);
 for(const a of managed)register(a.cidr.split('/')[0],a.interface);
 return (text,allowLocalIP=false)=>{const found=new Set<string>();for(const word of text.split(/[\s,;()[\]]+/).filter(Boolean)){if(names.has(word)){const name=names.get(word);if(name)found.add(name)}else if(allowLocalIP){for(const iface of byIP.get(word)||[]){const name=names.get(iface);if(name)found.add(name)}}}return [...found].join(' / ')};
}
const NamesContext=createContext<Resolver>(()=>'');
export function InterfaceNamesProvider({links,vlans,addresses,managedAddresses,children}:{links:Link[],vlans:VLAN[],addresses:RuntimeAddress[],managedAddresses:Address[],children:React.ReactNode}){
 const resolver=useMemo(()=>makeInterfaceResolver(links,vlans,addresses,managedAddresses),[links,vlans,addresses,managedAddresses]);return <NamesContext.Provider value={resolver}>{children}</NamesContext.Provider>;
}
export const useInterfaceNames=()=>useContext(NamesContext);
export function friendlyColumn(heading:string,labels:string[],className:string):string|null{
 switch(heading){
 case 'Interface':return 'Interface name';
 case 'System interface':return labels.includes('Interface name')||(className.includes('compact-vlans')&&labels.includes('Name'))?null:'Interface name';
 case 'Parent':return 'Parent name';
 case 'Ingress':return 'Ingress interface name';
 case 'Incoming interface':return 'Incoming interface name';
 case 'Allowed outgoing interface':return 'Outgoing interface name';
 case 'Gateway / interface':return 'Interface name';
 case 'Sources / ingress':return 'Ingress interface name';
 case 'Transport / export':return 'Source interface name';
 default:return null;
 }
}

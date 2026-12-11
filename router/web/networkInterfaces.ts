export type InterfaceContext={name:string,vrf?:string,disabled?:boolean};
export function interfaceVRF(name:string,vlans:InterfaceContext[],ports:InterfaceContext[]=[]){return vlans.find(v=>v.name===name)?.vrf||ports.find(v=>v.name===name)?.vrf||''}
export function vrfInterfaces(vrf:string,vlans:InterfaceContext[],ports:InterfaceContext[]=[]){return [...vlans,...ports].filter(v=>v.vrf===vrf&&!v.disabled).map(v=>v.name)}
export function interfaceChoices(live:{ifname:string}[],metrics:{name:string}[],vlans:InterfaceContext[]){return [...new Set([...live.map(v=>v.ifname),...metrics.map(v=>v.name),...vlans.map(v=>v.name)])].filter(name=>name!=='lo')}

export const settingsSections=[
 {key:'interfaces',label:'Interfaces',icon:'⇆'},
 {key:'ip',label:'IP addresses',icon:'⌗'},
 {key:'vlans',label:'VLANs',icon:'⋈'},
 {key:'static-routes',label:'Static routes',icon:'↗'},
 {key:'policy',label:'Policy routing',icon:'⇢'},
 {key:'vrf',label:'VRF & client paths',icon:'◈'},
 {key:'firewall',label:'Firewall',icon:'▣'},
 {key:'guards',label:'Forwarding guards',icon:'◇'},
 {key:'source-nat',label:'Source NAT',icon:'⇄'},
 {key:'destination-nat',label:'Destination NAT',icon:'⇥'},
 {key:'nat',label:'NAT & forwarding',icon:'⇄'},
 {key:'bgp',label:'BGP',icon:'◎'},
];
type NavigationItem={key:string,label:string,icon:string,page:string,tab?:string};
export const routeSections:NavigationItem[]=[
 {key:'dynamic',label:'Dynamic Routes',icon:'⇣',page:'Dynamic routes'},
 {key:'static',label:'Static Routes',icon:'↗',page:'System Settings',tab:'Static routes'},
 {key:'policy',label:'Policy Routing',icon:'⇢',page:'System Settings',tab:'Policy routing'},
 {key:'rules',label:'Routing Rules',icon:'⇢',page:'System Settings',tab:'Routing rules'},
 {key:'table',label:'Routing Table',icon:'≡',page:'Routing table'},
];
export function isRouteView(page:string,tab:string){return routeSections.some(s=>s.page===page&&(!s.tab||s.tab===tab))}
export const navigationItems:NavigationItem[]=[
 {key:'overview',label:'Overview',icon:'◫',page:'Overview'},
 {key:'interfaces',label:'Interfaces',icon:'⇆',page:'System Settings',tab:'Interfaces'},
 {key:'ip',label:'IP Address',icon:'⌗',page:'System Settings',tab:'IP addresses'},
 {key:'bgp',label:'BGP',icon:'◎',page:'System Settings',tab:'BGP'},
 {key:'route',label:'Routing',icon:'↗',page:'Dynamic routes'},
 {key:'address-lists',label:'Address Lists',icon:'≡',page:'System Settings',tab:'Address Lists'},
 {key:'vrf',label:'VRF & client paths',icon:'◈',page:'System Settings',tab:'VRF & client paths'},
 {key:'graphs',label:'Graphs',icon:'▥',page:'Graphs'},
 {key:'scheduler',label:'Scheduler',icon:'◷',page:'Scheduler'},
 ...settingsSections.filter(s=>['firewall','guards','source-nat','destination-nat','nat'].includes(s.key)).map(s=>({...s,page:'System Settings',tab:s.label})),
 {key:'qos',label:'QoS',icon:'⇅',page:'QoS'},
 {key:'tuning',label:'Tuning settings',icon:'⚙',page:'Tuning settings'},
 {key:'maintenance',label:'Updates & Backup',icon:'',page:'Updates & Backup'},
 {key:'appearance',label:'Appearance',icon:'◐',page:'Appearance'},
 {key:'tools',label:'Tools',icon:'⚒',page:'Tools'},
];
export const interfaceSections:NavigationItem[]=[
 {key:'all',label:'All interfaces',icon:'⇆',page:'System Settings',tab:'Interfaces'},
 {key:'ethernet',label:'Ethernet',icon:'⇆',page:'System Settings',tab:'Ethernet'},
 {key:'vlan',label:'VLAN',icon:'⋈',page:'System Settings',tab:'VLANs'},
];
export function isInterfaceView(page:string,tab:string){return interfaceSections.some(s=>s.page===page&&s.tab===tab)}
export function navigationActive(item:NavigationItem,page:string,tab:string){return item.key==='graphs'?(page==='Graphs'||page==='Resource graphs'):item.key==='interfaces'?isInterfaceView(page,tab):item.key==='route'?isRouteView(page,tab):page===item.page&&(!item.tab||item.tab===tab)}
const legacyTabs:Record<string,string>={interfaces:'Interfaces',ip:'IP addresses',vlans:'VLANs',routes:'Static routes',policy:'Policy routing',vrf:'VRF & client paths',firewall:'Firewall',guards:'Forwarding guards','source-nat':'Source NAT','destination-nat':'Destination NAT',nat:'NAT & forwarding',bgp:'BGP'};
export function readView(hash=window.location.hash){
 const [key,sub,editor]=hash.replace(/^#/,'').split('/');
 if(key==='interfaces'){const item=interfaceSections.find(s=>s.key===sub)||interfaceSections[0];return {page:item.page,tab:item.tab!,addingVLAN:item.key==='vlan'&&editor==='new'}}
 if(key==='vlans')return {page:'System Settings',tab:'VLANs',addingVLAN:sub==='new'};
 if(key==='route'&&sub==='wireos')return {page:'System Settings',tab:'Routing rules',addingVLAN:false};
 if(key==='settings')return {page:'System Settings',tab:legacyTabs[sub]||'IP addresses',addingVLAN:sub==='vlans'&&editor==='new'};
 const route=key==='route'?(routeSections.find(s=>s.key===sub)||routeSections.find(s=>s.key==='static')!):key==='routes'?routeSections.find(s=>s.key==='table'):key==='static-routes'?routeSections.find(s=>s.key==='static'):key==='policy'?routeSections.find(s=>s.key==='policy'):undefined;
 if(route)return {page:route.page,tab:route.tab||'IP addresses',addingVLAN:false};
 if(key==='resource-graphs')return {page:'Resource graphs',tab:'IP addresses',addingVLAN:false};
 const item=navigationItems.find(p=>p.key===key)||navigationItems[0];
 return {page:item.page,tab:item.tab||'IP addresses',addingVLAN:key==='vlans'&&sub==='new'};
}
export function viewHash(page:string,tab:string,addingVLAN=false,graphInterface=''){
 if(page==='Resource graphs')return '#resource-graphs';
 if(page==='Graphs')return '#graphs'+(graphInterface?'/'+encodeURIComponent(graphInterface):'');
 const network=interfaceSections.find(s=>s.page===page&&s.tab===tab);if(network)return '#interfaces/'+network.key+(network.key==='vlan'&&addingVLAN?'/new':'');
 const route=routeSections.find(s=>s.page===page&&(!s.tab||s.tab===tab));
 if(route)return '#route/'+route.key;
 const item=page==='System Settings'?navigationItems.find(p=>p.tab===tab)||navigationItems.find(p=>p.key==='ip')!:navigationItems.find(p=>p.page===page&&!p.tab)||navigationItems[0];
 return '#'+item.key+(item.key==='vlans'&&addingVLAN?'/new':'');
}
export function automaticVLANInterface(parent:string,id:number){
 if(!/^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$/.test(parent)||!Number.isInteger(id)||id<1||id>4094)return '';
 const name=`${parent}.${id}`;if(name.length<=15)return name;
 let hash=0x811c9dc5;for(let i=0;i<parent.length;i++)hash=Math.imul(hash^parent.charCodeAt(i),0x01000193)>>>0;
 return `v${hash.toString(16).padStart(8,'0')}.${id}`;
}

export function readGraphInterface(hash=window.location.hash){
 const [key,name]=hash.replace(/^#/,'').split('/');if(key!=='graphs'||!name)return '';
 try{const value=decodeURIComponent(name);return /^[a-zA-Z][a-zA-Z0-9_.-]{0,14}$/.test(value)?value:''}catch{return ''}
}

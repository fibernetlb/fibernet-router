import {createContext,useContext} from 'react';
export type GraphKind='interfaces'|'resources'|'qos'|'destination-nat'|'source-nat';
export type ManagedGraph={kind:GraphKind,id:string,profileId?:number,name:string,removed:boolean,available:boolean,disabled:boolean,history:boolean};
export type GraphCatalog={graphs:ManagedGraph[],order:'asc'|'desc',revision:string,storageError:string,readOnly:boolean};
export const GraphPreferencesContext=createContext<GraphCatalog|null>(null);
export const graphKey=(g:Pick<ManagedGraph,'kind'|'id'|'profileId'>)=>`${g.kind}/${g.profileId||0}/${g.id}`;
export function orderedGraphOptions<T extends {value:string,label:string}>(options:T[],order:'asc'|'desc'){return [...options].sort((a,b)=>{if(!a.value)return -1;if(!b.value)return 1;return a.label.localeCompare(b.label,undefined,{numeric:true,sensitivity:'base'})*(order==='desc'?-1:1)})}
export function useGraphOptions<T extends {value:string,label:string}>(options:T[],scope?:{kind:GraphKind,profileId?:number}){const prefs=useContext(GraphPreferencesContext);if(!prefs)return options;const filtered=scope?options.filter(o=>!o.value||!prefs.graphs.some(g=>g.kind===scope.kind&&(g.profileId||0)===(scope.profileId||0)&&g.id===o.value&&g.removed)):options;return orderedGraphOptions(filtered,prefs.order)}

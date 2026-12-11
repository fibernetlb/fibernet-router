export type ResourceKind='cpu'|'ram'|'swap'|'load';
export const resourceNames:Record<ResourceKind,string>={cpu:'CPU',ram:'RAM',swap:'Swap',load:'Load'};
export type SavedResourcePoint={at:number,values:Record<string,number>,seconds:number};
export type SavedResourceSeries={key:string,label:string,max:number,average:number,current:number,currentAt:number,coverage:number};
export type SavedResourceGraph={key:string,label:string,step:number,window:number,points:SavedResourcePoint[],series:SavedResourceSeries[],coverage:number,capacity:number};
export type SavedResourceGroup={key:ResourceKind,label:string,unit:'percent'|'bytes'|'load',graphs:SavedResourceGraph[]};
export type SavedResourceHistory={firstSeen:number,lastSeen:number,now:number,resources:SavedResourceGroup[],storageError:string};
export const resourceColors:Record<string,string>={cpu:'#009900',peakCpu:'#0000ff',memoryUsed:'#009900',memoryAvailable:'#0000ff',swapUsed:'#009900',load1:'#009900',load5:'#0000ff',load15:'#555555'};
export function resourceValue(value:number,unit:SavedResourceGroup['unit']){if(!Number.isFinite(value)||value<0)return '—';return unit==='bytes'?(value/1024**3).toFixed(2)+' GiB':unit==='percent'?value.toFixed(2)+'%':value.toFixed(2)}
export function resourceAxis(group:SavedResourceGroup,graph:SavedResourceGraph){
 const divisor=group.unit==='bytes'?1024**3:1,raw=Math.max(0,graph.capacity,...graph.series.map(s=>s.max))/divisor;
 const step=10**Math.floor(Math.log10(Math.max(1,raw))),max=group.unit==='percent'?100:group.unit==='bytes'?Math.max(1,Math.ceil(raw)):Math.max(1,Math.ceil(raw/step)*step);
 const format=(value:number)=>(Number.isInteger(value)?String(value):value.toFixed(value<1?2:1))+(group.unit==='percent'?'%':group.unit==='bytes'?' GiB':'');
 return{max,divisor,ticks:[0,.25,.5,.75,1].map(f=>({value:max*f,label:format(max*f)}))};
}
export function savedResourceSegments(graph:SavedResourceGraph,key:string){
 const rows:SavedResourcePoint[][]=[];let segment:SavedResourcePoint[]|null=null;
 for(const point of graph.points){const v=point.values[key];if(typeof v!=='number'||!Number.isFinite(v)||v<0){segment=null;continue};if(!segment||point.at-segment[segment.length-1].at>graph.step*1.5){segment=[];rows.push(segment)}segment.push(point)}
 return rows;
}

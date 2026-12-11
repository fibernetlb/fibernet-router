import {useGraphOptions,type GraphKind} from './graphPreferences';
import React from 'react';
import {trafficTimeAxis} from './trafficTime';

export type HistoryPoint={at:number,value:number|null|undefined};
export type HistorySeries={key:string,label:string,points:HistoryPoint[],max:number,average:number,current:number,currentAt?:number,coverage?:number,color?:string};
type Window={key:string,label:string,step:number,window:number,coverage:number};
type Axis={max:number,ticks:{value:number,label:string}[]};
export const graphColors=['#009900','#0000ff','#555555'];
export function graphAverage(step:number){return step===300?'5 Minute':step===1800?'30 Minute':step===7200?'2 Hour':step===86400?'1 Day':`${step} Second`}
export function graphSegments(points:HistoryPoint[],step:number){
 const segments:{at:number,value:number}[][]=[];let last:typeof segments[number]|null=null;
 for(const point of points){if(!Number.isFinite(point.at)||typeof point.value!=='number'||!Number.isFinite(point.value)||point.value<0){last=null;continue}if(!last||point.at-last[last.length-1].at>step*1.5){last=[];segments.push(last)}last.push({at:point.at,value:point.value})}
 return segments;
}
export function GraphSelector({label,value,options,onChange,scope}:{label:string,value:string,scope?:{kind:GraphKind,profileId?:number},options:{value:string,label:string,disabled?:boolean}[],onChange:(value:string)=>void}){const sortedOptions=useGraphOptions(options,scope),removed=options.find(o=>o.value===value&&!sortedOptions.some(v=>v.value===value)),visibleOptions=removed?[{...removed,label:removed.label+' · Removed',disabled:true},...sortedOptions]:sortedOptions;return <label className="field graph-selector"><span>{label}</span><select aria-label={label} value={value} onChange={e=>onChange(e.target.value)}>{visibleOptions.map(o=><option key={o.value} value={o.value} disabled={o.disabled}>{o.label}</option>)}</select></label>}
export function HistoryGraph({title,label,graph:g,now,axis,series,formatValue,action,empty,className='',live=false}:{title:string,label:string,graph:Window,now:number,axis:Axis,series:HistorySeries[],formatValue:(value:number)=>string,action?:React.ReactNode,empty:string,className?:string,live?:boolean}){
 const width=720,height=195,left=100,right=12,top=15,bottom=48,w=width-left-right,h=height-top-bottom,start=now-g.window;
 const x=(at:number)=>left+Math.max(0,Math.min(1,(at-start)/g.window))*w,y=(v:number)=>top+h-Math.max(0,Math.min(1,v/Math.max(1e-12,axis.max)))*h;
 const centered=(at:number)=>Math.min(now,at+(live?0:g.step/2));
 const time=live?{interval:'10 seconds',ticks:Array.from({length:Math.floor(g.window/10)+1},(_,i)=>({at:now-Math.floor(g.window/10)*10+i*10,label:new Date((now-Math.floor(g.window/10)*10+i*10)*1000).toLocaleTimeString([],{hour12:false})}))}:trafficTimeAxis(start,now,g.key);
 const prepared=series.map((s,i)=>({...s,color:s.color||graphColors[i%graphColors.length],segments:graphSegments(s.points,g.step)})),hasPoints=prepared.some(s=>s.segments.length>0);
 return <section className={'history-card unified-history-card '+className}><header><h2>{title}</h2>{action||<span>{live?'Live samples':graphAverage(g.step)+' Average'}</span>}</header><svg className="history-svg" viewBox={`0 0 ${width} ${height}`} role="img" aria-label={label}>
 <rect x={left} y={top} width={w} height={h} className="history-plot-background"/>
 {axis.ticks.map(t=><g key={t.value}><line x1={left} y1={y(t.value)} x2={width-right} y2={y(t.value)} className="history-grid"/><text x={left-9} y={y(t.value)+4} textAnchor="end">{t.label}</text></g>)}
 {time.ticks.map(t=><line key={t.at} x1={x(t.at)} x2={x(t.at)} y1={top} y2={top+h} className="history-grid"/>)}
 {prepared.map((s,index)=><g key={s.key} data-series={s.key}>{s.segments.map((points,j)=>{const path=points.map((p,i)=>`${i?'L':'M'}${x(centered(p.at)).toFixed(2)},${y(p.value).toFixed(2)}`).join(' '),last=points[points.length-1];return <g key={j}>{index===0&&<path d={path+` L${x(centered(last.at)).toFixed(2)},${y(0)} L${x(centered(points[0].at)).toFixed(2)},${y(0)} Z`} className="history-in-area"/>}<path d={path} className={index===0?'history-in':index===1?'history-out':'history-extra'} stroke={s.color}/>{j===s.segments.length-1&&<circle cx={x(centered(last.at))} cy={y(last.value)} r="2.5" fill={s.color}/>}</g>})}</g>)}
 {time.ticks.map(t=><g key={t.at}><title>{new Date(t.at*1000).toLocaleString()}</title><line x1={x(t.at)} x2={x(t.at)} y1={top+h} y2={top+h+5} className="history-grid"/>{t.label&&<text x={x(t.at)} y={top+h+18} textAnchor={x(t.at)<left+25?'start':x(t.at)>width-right-25?'end':'middle'}>{t.label}</text>}</g>)}
 <text x={left} y={height-5}>Time divisions: {time.interval} · local time</text><text x={width-right} y={height-5} textAnchor="end">{new Date(now*1000).toLocaleDateString()}</text>
 </svg>{!hasPoints&&<p className="history-empty">{empty}</p>}
 {prepared.map((s,i)=><div key={s.key} className="history-stat-line"><i className={i===0?'history-swatch in':i===1?'history-swatch out':'history-swatch extra'} style={i>1?{background:s.color}:undefined}/><strong>{s.label}</strong><span>Max <b>{s.coverage?formatValue(s.max):'—'}</b></span><span>Average <b>{s.coverage?formatValue(s.average):'—'}</b></span><span title={s.currentAt?new Date(s.currentAt*1000).toLocaleString():undefined}>Current <b>{s.coverage?formatValue(s.current):'—'}</b></span></div>)}
 <small className="history-coverage">{live?'Current = latest live sample.':`${(g.coverage/3600).toFixed(2)} hours observed in this window. Current = latest available bucket average; the active bucket is partial.`} Gaps mean no samples.</small>
 </section>;
}

export type TrafficTimeTick={at:number,label:string};
export function trafficTimeAxis(start:number,end:number,key:string){
 if(!Number.isFinite(start)||!Number.isFinite(end)||end<=start)return {ticks:[] as TrafficTimeTick[],interval:''};
 const kind=key==='daily'?'hour':key==='weekly'?'day':key==='monthly'?'week':'month';
 const interval=kind==='hour'?'1 hour':kind==='day'?'1 day':kind==='week'?'1 week':'1 month';
 const ticks:TrafficTimeTick[]=[];const d=new Date(start*1000);d.setMilliseconds(0);d.setSeconds(0);d.setMinutes(0);
 if(kind!=='hour')d.setHours(0);
 if(kind==='week')d.setDate(d.getDate()-(d.getDay()+6)%7);
 if(kind==='month')d.setDate(1);
 const advance=()=>{if(kind==='hour')d.setTime(d.getTime()+3600000);else if(kind==='month')d.setMonth(d.getMonth()+1);else d.setDate(d.getDate()+(kind==='week'?7:1))};
 while(d.getTime()/1000<start)advance();
 for(let i=0;i<400&&d.getTime()/1000<=end;i++,advance()){
  const at=d.getTime()/1000;
  const label=kind==='hour'?(d.getHours()%3===0?d.toLocaleTimeString([],{hour:'2-digit',minute:'2-digit',hour12:false}):''):kind==='day'?d.toLocaleDateString([],{weekday:'short',day:'numeric'}):kind==='week'?d.toLocaleDateString([],{month:'short',day:'numeric'}):d.toLocaleDateString([],{month:'short',year:'2-digit'});
  ticks.push({at,label});
 }
 return {ticks,interval};
}

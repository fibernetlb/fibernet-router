/** Axis values stay in bits/second; every tick uses one SI unit. */
export function trafficScale(peak:number){
 const target=Math.max(1,Number.isFinite(peak)&&peak>0?peak*1.05:1);
 const rawStep=target/5,power=10**Math.floor(Math.log10(rawStep));
 const multiplier=[1,2,2.5,5,10].find(n=>n*power>=rawStep)||10;
 const step=multiplier*power,count=Math.ceil(target/step),max=count*step;
 const units=['bps','Kbps','Mbps','Gbps','Tbps'];let index=0,factor=1;
 while(max/factor>=1000&&index<units.length-1){factor*=1000;index++}
 let decimals=0;while(decimals<6&&Math.abs(step/factor*10**decimals-Math.round(step/factor*10**decimals))>1e-7)decimals++;
 const label=(value:number)=>`${(Math.max(0,value)/factor).toFixed(decimals)} ${units[index]}`;
 return {max,step,unit:units[index],factor,ticks:Array.from({length:count+1},(_,i)=>({value:(count-i)*step,label:label((count-i)*step)}))};
}

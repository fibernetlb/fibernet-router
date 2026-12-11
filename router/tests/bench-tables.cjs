const {performance}=require('node:perf_hooks');
const baseline=require('../build/baseline-settingColumns.cjs'),fast=require('../build/settingColumns.cjs');
const oldSort=require('../build/baseline-dataTable.cjs').tableRowOrder,newSort=require('../build/dataTable.cjs').tableRowOrder;
const records=Array.from({length:64},(_,i)=>({name:'Rule '+i,sources:['100.100.0.0/16'],destinations:Array.from({length:512},(_,j)=>`10.${i}.${j>>1}.${j%2?128:0}/25`),destinationASNPrefixes:Array.from({length:512},(_,j)=>`10.${i}.${j>>1}.${j%2?128:0}/25`),disabled:false}));
function timed(f){const start=performance.now();f();return +(performance.now()-start).toFixed(2)}
for(const r of records){baseline.settingColumns('sourceNat',r);fast.settingColumns('sourceNat',r)}
const setting=[];for(let pass=0;pass<5;pass++)setting.push({before:timed(()=>{for(let i=0;i<20;i++)for(const r of records)baseline.settingColumns('sourceNat',r)}),after:timed(()=>{for(let i=0;i<20;i++)for(const r of records)fast.settingColumns('sourceNat',r)})});
const rows=Array.from({length:3000},(_,i)=>({id:i,value:String((i*7919)%3000)+' Mbps'}));let beforeCalls=0,afterCalls=0;
const before=timed(()=>oldSort(rows,r=>r.value,'',r=>{beforeCalls++;return r.value},'Rate',false));const after=timed(()=>newSort(rows,r=>r.value,'',r=>{afterCalls++;return r.value},'Rate',false));
console.log(JSON.stringify({settingRefreshPasses:setting,sort3000Rows:{beforeMs:before,afterMs:after,beforeKeyExtractions:beforeCalls,afterKeyExtractions:afterCalls}},null,2));

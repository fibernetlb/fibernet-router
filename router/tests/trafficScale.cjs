const assert=require('node:assert/strict');
const {trafficScale}=require('../build/trafficScale.cjs');
for(const peak of [0,1,999,1000,12500,950000,12e6,578.47e6,950e6,2.07e9,10e9,40e9]){
 const s=trafficScale(peak);assert.ok(s.max>=peak);assert.ok(s.ticks.length>=3&&s.ticks.length<=7);assert.equal(s.ticks.at(-1).value,0);
 for(const tick of s.ticks){assert.ok(tick.label.endsWith(' '+s.unit));assert.ok(Math.abs(parseFloat(tick.label)*s.factor-tick.value)<=Math.max(1e-6,tick.value*1e-9));}
}
const gigabit=trafficScale(2.07e9);assert.equal(gigabit.unit,'Gbps');assert.deepEqual(gigabit.ticks.map(t=>t.label),['2.5 Gbps','2.0 Gbps','1.5 Gbps','1.0 Gbps','0.5 Gbps','0.0 Gbps']);
const boundary=trafficScale(950e6);assert.equal(boundary.unit,'Gbps');assert.ok(boundary.ticks.some(t=>t.label==='0.8 Gbps'));
console.log('PASS: consistent SI units, exact numeric tick values, zero baseline, rounded headroom and sub-/multi-gigabit scales');

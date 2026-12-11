const assert=require('node:assert/strict');
const {moveNATRule,normalizeNATOrder,sourceNATPositionPriorities}=require('../build/sourceNatOrder.cjs');
const rules=[{name:'NAT only'},{name:'Broad',routingVRF:'vrf-nova',routingPriority:20},{name:'Selective',routingVRF:'vrf-nova',routingPriority:5,disabled:true}];
assert.deepEqual(sourceNATPositionPriorities(rules,[1,3]),[2,4,5]);
const moved=moveNATRule(rules,2,0),normalized=normalizeNATOrder(moved,[1,3]);
assert.deepEqual(normalized.map(r=>r.name),['Selective','NAT only','Broad']);assert.equal(normalized[0].routingPriority,2);assert.equal(normalized[2].routingPriority,5);assert.equal(normalized[0].disabled,true);
assert.deepEqual(rules.map(r=>r.name),['NAT only','Broad','Selective']);assert.equal(rules[1].routingPriority,20);
assert.deepEqual(moveNATRule(moved,0,2),rules);for(const args of [[-1,0],[3,0],[0,3],[0,.5]])assert.throws(()=>moveNATRule(rules,...args));
console.log('PASS: move first/last, automatic priorities, standalone reservations, disabled rows and immutable drafts');

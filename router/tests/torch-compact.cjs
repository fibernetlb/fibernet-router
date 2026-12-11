const assert=require('node:assert/strict');
const {defaultTorchSettings,readTorchPresets,torchCSV,torchRequestBody}=require('../build/torchData.cjs');
const s={...defaultTorchSettings,interface:'eth0',sourceAddress:'100.100.100.7',destinationPorts:'443'};
const good=readTorchPresets(JSON.stringify([{name:'Client',settings:s}]));assert.equal(good.length,1);assert.notEqual(good[0].settings.collect,s.collect);assert.equal(good[0].settings.destinationPorts,'443');assert.deepEqual(torchRequestBody(good[0].settings),torchRequestBody(s));
for(const raw of ['garbage','{}',JSON.stringify([{name:'Bad',settings:{...s,sampleSeconds:0}}]),JSON.stringify([{name:'Bad',settings:{...s,duration:-1}}])])assert.deepEqual(readTorchPresets(raw),[]);
assert.equal(readTorchPresets(JSON.stringify([{name:'A',settings:s},{name:'A',settings:s}])).length,1);
const csv=torchCSV([{seenAt:1,flow:{id:'x',source:'=formula',destination:'1.1.1.1',sourcePort:12000,destinationPort:443,protocol:'tcp',txMbps:5,rxMbps:12,txPPS:7,rxPPS:9,idle:false}}],'eth0');assert.ok(csv.startsWith('"Interface"'));assert.ok(csv.includes('"\'=formula"'));assert.ok(csv.includes('"12000","1.1.1.1","443"'));assert.ok(csv.endsWith('\r\n'));
console.log('PASS: saved views preserve capture request settings; invalid storage and duplicates rejected; CSV includes ports/rates and escapes spreadsheet formulas.');

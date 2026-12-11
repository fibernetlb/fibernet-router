const assert=require('node:assert/strict');
const {checkedFirewallDraft,firewallSubnetSummary}=require('../build/firewallData.cjs');
const base={name:' Test ',protocol:'any',destinationPort:443,disabled:true};
const input={sources:'100.100.100.9/22 # Clients\n100.100.104.0/22',destinations:'203.0.113.0/24',sourceExcludedSubnets:'100.100.100.5/32 # Exempt client',destinationExcludedSubnets:'203.0.113.53/32 # DNS'};
const saved=checkedFirewallDraft(base,input);
assert.equal(saved.name,'Test');assert.equal(saved.destinationPort,0);assert.deepEqual(saved.sources,['100.100.100.0/22','100.100.104.0/22']);assert.deepEqual(saved.sourceExcludedSubnets,['100.100.100.5/32']);assert.equal(saved.prefixComments.destinationExcludedSubnets['203.0.113.53/32'],'DNS');assert.equal(saved.disabled,true);
const blank=checkedFirewallDraft({...base,protocol:'udp',destinationPort:443},Object.fromEntries(Object.keys(input).map(k=>[k,''])));assert.equal(blank.destinationPort,443);assert.deepEqual(blank.sources,[]);
assert.throws(()=>checkedFirewallDraft(base,{...input,destinations:'https://invalid/'}));
assert.equal(firewallSubnetSummary(saved.sources),'100.100.100.0/22 +1');assert.equal(firewallSubnetSummary([],'None'),'None');
console.log('PASS: Firewall include/exclude drafts, canonicalization, subnet comments, Any protocol, legacy UDP 443, invalid input, compact summaries.');


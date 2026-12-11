const assert=require('node:assert/strict');
const {checkedPrefixNotes}=require('../build/policyData.cjs');
const {formatPrefixes,copyName}=require('../build/notes.cjs');
const {sourceNATDraft}=require('../build/sourceNatData.cjs');
const text='100.108.184.3/24 # Client pool\n1.1.1.0/24 # Cloudflare DNS # secondary';
const p=checkedPrefixNotes(text);assert.deepEqual(p.prefixes,['100.108.184.0/24','1.1.1.0/24']);assert.equal(p.comments['100.108.184.0/24'],'Client pool');
assert.deepEqual(checkedPrefixNotes(formatPrefixes(p.prefixes,p.comments)).comments,p.comments);
for(const bad of ['1.1.1.0/24 2.2.2.0/24 # ambiguous','garbage # note','1.1.1.0/24 # '+'x'.repeat(513)])assert.throws(()=>checkedPrefixNotes(bad));
assert.deepEqual(checkedPrefixNotes('1.1.1.0/24, 2.2.2.0/24; 3.3.3.0/24').prefixes,['1.1.1.0/24','2.2.2.0/24','3.3.3.0/24']);
const rule={name:'Test',publicIP:'91.240.83.187',ingress:'eth0',egress:['eth1']};const saved=sourceNATDraft(rule,'100.64.0.0/10 # Subscribers','1.1.1.0/24 # Static destination');assert.equal(saved.prefixComments.destinations['1.1.1.0/24'],'Static destination');assert.deepEqual(saved.destinations,['1.1.1.0/24']);
assert.equal(copyName('Test',['Test','Test copy']),'Test copy 2');console.log('PASS: canonical prefix comments, round trip, invalid notes rejected, legacy separators, NAT save and copy names');

const lists=[{name:'Clients',subnets:['100.64.0.0/10']},{name:'CDN',subnets:['1.1.1.0/24']}];
const withLists=sourceNATDraft({...rule,sourceAddressLists:['Clients'],destinationAddressLists:['CDN'],sourceExcludedSubnets:['100.108.184.3/32']},'', '203.0.113.0/24 # Static',lists);
assert.deepEqual(withLists.sources,['100.64.0.0/10']);assert.ok(withLists.destinations.includes('1.1.1.0/24'));assert.deepEqual(withLists.destinationStaticSubnets,['203.0.113.0/24']);assert.deepEqual(withLists.sourceStaticSubnets,[]);assert.deepEqual(withLists.sourceExcludedSubnets,['100.108.184.3/32']);assert.deepEqual(withLists.destinationAddressLists,['CDN']);
console.log('PASS: list-only source, static plus named destinations, references and exclusions preserved');

const exceptReal=[{name:'Real Subnets',subnets:['95.214.212.0/24']}];const wildcard=sourceNATDraft({...rule,sourceExcludedAddressLists:['Real Subnets']},'0.0.0.0/0','',exceptReal);assert.deepEqual(wildcard.sources,['0.0.0.0/0']);assert.deepEqual(wildcard.sourceExcludedAddressLists,['Real Subnets']);assert.throws(()=>sourceNATDraft(rule,'0.0.0.0/0',''));console.log('PASS: Any source with named exceptions and no-exception rejection');

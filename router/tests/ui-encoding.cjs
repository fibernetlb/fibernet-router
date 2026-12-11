const assert=require('node:assert/strict'),fs=require('node:fs'),path=require('node:path');
const {renderToStaticMarkup}=require('react-dom/server');
const {settingColumns,settingSearchText}=require('../build/settingColumns.cjs');
const bad=/\u00e2(?:\u20ac|\u0080|\u2020|\u00a0)|\u00c2[\u00a0\u00b7]|\u00c3[\u0080-\u00bf\u0192]|\u00f0\u0178|\u00ef\u00bf/;
for(const file of fs.readdirSync('web').filter(name=>/\.tsx?$/.test(name))){const text=new TextDecoder('utf-8',{fatal:true}).decode(fs.readFileSync(path.join('web',file)));assert.ok(!bad.test(text),'Mojibake marker in '+file)}
const blank=settingColumns('encoding',{missing:undefined}).find(c=>c.key==='missing');assert.ok(renderToStaticMarkup(blank.node).includes('>\u2014</span>'));
assert.equal(settingSearchText({first:1,second:2}),'First: 1 \u00b7 Second: 2');
const long=settingColumns('encoding',{long:'a'.repeat(120)}).find(c=>c.key==='long');assert.ok(renderToStaticMarkup(long.node).includes('aaa\u2026</span>'));
assert.ok(settingColumns('wireos',{}).some(c=>c.label==='Clients \u2192 WireOS enabled'));
console.log('PASS: all UI sources are valid UTF-8; no mojibake markers; em dash, separator, ellipsis, and arrow render correctly.');

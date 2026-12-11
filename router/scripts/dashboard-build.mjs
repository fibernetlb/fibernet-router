import {createHash} from 'node:crypto';
import {readdirSync,readFileSync,writeFileSync} from 'node:fs';
import {join} from 'node:path';
const hash=createHash('sha256');
function scan(dir){for(const name of readdirSync(dir).sort()){const path=join(dir,name);if(name==='dashboardBuild.ts')continue;if(/\.(tsx?|css|html)$/.test(name)){hash.update(path);hash.update(readFileSync(path))}}}
scan('web');scan('static');
const version=hash.digest('hex');
writeFileSync('web/dashboardBuild.ts',`export const dashboardBuild=${JSON.stringify(version)};\n`);
writeFileSync('static/dashboard-version.json',JSON.stringify({version}));

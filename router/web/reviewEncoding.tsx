import React from 'react';
import {createRoot} from 'react-dom/client';
import {settingColumns,settingSearchText} from './settingColumns';
const blank=settingColumns('encoding',{missing:undefined}).find(c=>c.key==='missing')!;
const long=settingColumns('encoding',{long:'a'.repeat(120)}).find(c=>c.key==='long')!;
createRoot(document.getElementById('root')!).render(<main className="compact-console reference-console"><section className="panel compact-panel"><h2>Dashboard text rendering</h2><table className="searchable-table"><thead><tr><th>Empty value</th><th>Separator</th><th>Truncated value</th></tr></thead><tbody><tr><td id="blank">{blank.node}</td><td id="separator">{settingSearchText({first:1,second:2})}</td><td id="ellipsis">{long.node}</td></tr></tbody></table></section></main>);

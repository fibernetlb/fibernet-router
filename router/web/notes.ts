export type ItemNotes={comment?:string,prefixComments?:Record<string,Record<string,string>>};
export function prefixLines(text:string){
 const tokens:string[]=[],comments:Record<string,string>={},errors:string[]=[];
 for(const line of text.split(/\r?\n/)){const split=line.indexOf('#'),head=split<0?line:line.slice(0,split),comment=split<0?'':line.slice(split+1).trim(),rows=head.split(/[\s,;]+/).filter(Boolean);
  if(comment&&rows.length>1){errors.push('Use one subnet per line when adding a comment.');continue}
  if(comment.length>512){errors.push('Subnet comments support at most 512 characters.');continue}
  tokens.push(...rows);if(comment&&rows.length===1)comments[rows[0]]=comment;
 }return {tokens,comments,errors};
}
export function formatPrefixes(rows:string[],comments:Record<string,string>={}){return rows.map(p=>p+(comments[p]?' # '+comments[p]:'')).join('\n')}
export function copyName(name:string,existing:string[]){for(let i=1;i<=10000;i++){const suffix=i===1?' copy':` copy ${i}`,candidate=name.slice(0,64-suffix.length)+suffix;if(!existing.includes(candidate))return candidate}throw new Error('Choose a different name for the copy.')}

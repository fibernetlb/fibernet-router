import React from 'react';
export function CommentField({value,onChange}:{value?:string,onChange:(comment:string)=>void}){return <label className="field"><span>Comment</span><textarea maxLength={512} rows={2} placeholder="Optional note" value={value||''} onChange={e=>onChange(e.target.value)}/></label>}

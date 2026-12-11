export type PingEvent={event:'start'|'line'|'heartbeat'|'end',resolvedTarget?:string,intervalMs?:number,output?:string,success?:boolean,exitCode?:number,durationMs?:number,error?:string};
export async function readPingStream(response:Response,onEvent:(event:PingEvent)=>void,signal:AbortSignal){
 if(!response.ok){const data=await response.json();throw Error(data.error||'Ping could not start')}
 if(!response.body)throw Error('Live ping streaming is unavailable in this browser.');
 const reader=response.body.getReader(),decoder=new TextDecoder();let buffer='',ended=false;
 function consume(){let at:number;while((at=buffer.indexOf('\n'))>=0){const line=buffer.slice(0,at);buffer=buffer.slice(at+1);if(!line.trim())continue;const value=JSON.parse(line) as PingEvent;if(!['start','line','heartbeat','end'].includes(value.event))throw Error('Unexpected ping response');onEvent(value);if(value.event==='end')ended=true}if(buffer.length>65536)throw Error('Ping response exceeded the output limit');}
 try{while(!signal.aborted){const chunk=await reader.read();if(chunk.done)break;buffer+=decoder.decode(chunk.value,{stream:true});consume();if(ended)break}buffer+=decoder.decode();consume();if(!signal.aborted&&!ended)throw Error('Ping connection closed. Press Start ping to reconnect.');}
 finally{await reader.cancel().catch(()=>{});reader.releaseLock()}
}
export const validPingInterval=(value:number)=>Number.isInteger(value)&&value>=100&&value<=60000;
export function savedPingInterval(){try{const value=Number(sessionStorage.getItem('natdeck.ping.intervalMs'));if(validPingInterval(value))return value}catch{}return 1000}

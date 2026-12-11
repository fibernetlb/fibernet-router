import type {SourceNATRule} from './sourceNatData';
export function sourceNATPositionPriorities(rules:SourceNATRule[],policyPriorities:number[]):number[]{
 const reserved=new Set(policyPriorities);let next=1;return rules.map(()=>{while(reserved.has(next))next++;return next++});
}
export function normalizeNATOrder(rules:SourceNATRule[],policyPriorities:number[]):SourceNATRule[]{
 const priorities=sourceNATPositionPriorities(rules,policyPriorities);return rules.map((r,i)=>(r.routingVRF||r.nextHop)?{...r,routingPriority:priorities[i]}:{...r});
}
export function moveNATRule(rules:SourceNATRule[],from:number,to:number):SourceNATRule[]{
 if(!Number.isInteger(from)||!Number.isInteger(to)||from<0||from>=rules.length||to<0||to>=rules.length)throw new Error('Rule position is no longer available.');
 const next=[...rules],rule=next.splice(from,1)[0];next.splice(to,0,rule);return next;
}

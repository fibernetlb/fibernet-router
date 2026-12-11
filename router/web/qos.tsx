import React from 'react';
import {SmartQoS} from './qosSmart';
export function QoS(props:{links:{ifname:string,ifalias?:string}[],readOnly:boolean,pending:boolean,onOpenGraph?:(profileId:number,id:string,name:string)=>void}){return <SmartQoS {...props}/>}

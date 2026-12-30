/** Caller-observed cached startup only. Never native health/recovery/restart. */
import {types} from 'node:util';
export const PROFILE='cigar.host-startup-lifecycle.v1';
const MAX=Number.MAX_SAFE_INTEGER;
const FIELDS=['protocol','core_version','epoch','host','port','tokenizer','max_frame_bytes','max_response_bytes','host_max_frame_bytes','host_max_response_bytes','execution','requires_hol_services','capabilities','transport_limits','storage'];
const TRANSPORT=['max_connections','max_connections_per_agent','max_inbound_bytes','max_outbound_bytes','frame_timeout_ms','write_timeout_ms','response_timeout_ms'];
const NAMES=['cached_handshake','core_version_match','startup_restored','observed_epoch_transitions','storage_mode_memory','storage_mode_checkpoint','storage_mode_rows','capability_pressure','capability_storage','capability_rows'];
const FLAGS=['snapshot','closed','expired','invalid','missing'];
function ensure(value:unknown):asserts value{if(!value)throw Error('InvalidHostStartupReply');}
function fields(value:unknown,names:string[]):Record<string,unknown>{
 ensure(value!==null&&typeof value==='object'&&!types.isProxy(value));const proto=Object.getPrototypeOf(value);ensure(proto===Object.prototype||proto===null);
 const keys=Reflect.ownKeys(value);ensure(keys.length===names.length&&keys.every(k=>typeof k==='string'&&names.includes(k)));
 const descriptors=Object.getOwnPropertyDescriptors(value),result:Record<string,unknown>=Object.create(null);for(const key of names){const d=descriptors[key];ensure(d&&'value' in d&&d.enumerable);result[key]=d.value;}return result;
}
function version(value:unknown):string{ensure(typeof value==='string'&&value.length<=44&&/^[0-9]{1,3}\.[0-9]{1,3}\.[0-9]{1,3}(?:-[A-Za-z0-9.-]{1,32})?$/.test(value));return value;}
function integer(value:unknown):number{ensure(typeof value==='number'&&Number.isSafeInteger(value)&&value>=0);return value;}
function featureList(value:unknown):string[]{
 ensure(value!==null&&typeof value==='object'&&!types.isProxy(value)&&Array.isArray(value)&&Object.getPrototypeOf(value)===Array.prototype);
 const lengthDescriptor=Object.getOwnPropertyDescriptor(value,'length');ensure(lengthDescriptor&&'value' in lengthDescriptor);const length=integer(lengthDescriptor.value);ensure(length<=64);
 const keys=Reflect.ownKeys(value);ensure(keys.length===length+1&&keys.every(k=>k==='length'||typeof k==='string'&&/^(0|[1-9][0-9]*)$/.test(k)&&Number(k)<length));
 const descriptors=Object.getOwnPropertyDescriptors(value),result:string[]=[];for(let i=0;i<length;i++){const d=descriptors[String(i)];ensure(d&&'value' in d&&typeof d.value==='string'&&d.value.length>0&&d.value.length<=128&&/^[\x00-\x7f]+$/.test(d.value));result.push(d.value);}return result;
}
function validateStartup(input:unknown,expected:string):[Record<string,number>,string]{
 const h=fields(input,FIELDS);ensure(h.protocol==='cigar.context-broker.v1'&&h.host==='127.0.0.1'&&h.execution==='single-owner-fair-dispatch'&&h.requires_hol_services===false);
 const core=version(h.core_version);const epoch=h.epoch;ensure(typeof epoch==='string'&&/^[0-9a-f]{64}$/.test(epoch));ensure(integer(h.port)>=1&&integer(h.port)<=65535);
 ensure(typeof h.tokenizer==='string'&&h.tokenizer.length>0&&h.tokenizer.length<=128&&/^[\x00-\x7f]+$/.test(h.tokenizer));
 for(const [key,value] of [['max_frame_bytes',2*1024**2],['max_response_bytes',8*1024**2],['host_max_frame_bytes',32*1024**2],['host_max_response_bytes',64*1024**2]] as [string,number][])ensure(integer(h[key])===value);
 for(const value of Object.values(fields(h.transport_limits,TRANSPORT)))integer(value);
 const features=featureList(h.capabilities);ensure(features.includes('mutual_grant_proof.v1'));
 const storage=fields(h.storage,['mode','restored']);ensure(['memory','sqlite-checkpoint.v1','sqlite-rows.v1'].includes(storage.mode as string)&&typeof storage.restored==='boolean');
 return [{cached_handshake:1,core_version_match:Number(core===expected),startup_restored:Number(storage.restored),observed_epoch_transitions:0,
 storage_mode_memory:Number(storage.mode==='memory'),storage_mode_checkpoint:Number(storage.mode==='sqlite-checkpoint.v1'),storage_mode_rows:Number(storage.mode==='sqlite-rows.v1'),
 capability_pressure:Number(features.includes('pressure_diagnostics.v1')),capability_storage:Number(features.includes('storage_diagnostics.v1')),capability_rows:Number(features.includes('storage.sqlite-rows.v1'))},epoch];
}
export interface ObservableResult{observe(value:number,attributes?:Record<string,string>):void;}
export interface ObservableGauge{addCallback(callback:(result:ObservableResult)=>void):void;removeCallback(callback:(result:ObservableResult)=>void):void;}
export interface Meter{createObservableGauge(name:string,options:{unit:string}):ObservableGauge;}
export class StartupLifecycleObserver{
 #expected:string;#epoch:string|null=null;#metrics:Record<string,number>|null=null;#transitions=0;#expires=0;#clock:()=>number;#ttl:number;#state='never_seen';#offered=0;#invalid=0;#failures=0;#bound=false;
 #registrations:{name:string;gauge:ObservableGauge;callback:(result:ObservableResult)=>void}[]=[];
 constructor(expectedCoreVersion:string,options:{ttlSeconds?:number;clock?:()=>number}={}){this.#expected=version(expectedCoreVersion);this.#ttl=options.ttlSeconds??30;ensure(Number.isFinite(this.#ttl)&&this.#ttl>0&&this.#ttl<=3600);this.#clock=options.clock??(()=>performance.now()/1000);}
 #clear(state:string){this.#epoch=null;this.#metrics=null;this.#state=state;}
 #now(){const value=this.#clock();ensure(Number.isFinite(value)&&value>=0);return value;}
 #expire(now:number){if(this.#metrics!==null&&now>=this.#expires)this.#clear('expired');}
 offer(capabilities:unknown=null){this.#offered=Math.min(MAX,this.#offered+1);if(this.#state==='closed')return this.diagnostics();try{const now=this.#now();this.#expire(now);if(capabilities===null){this.#clear('missing');return this.diagnostics();}const [metrics,epoch]=validateStartup(capabilities,this.#expected);if(this.#epoch!==null&&epoch!==this.#epoch)this.#transitions=Math.min(MAX,this.#transitions+1);this.#epoch=epoch;metrics.observed_epoch_transitions=this.#transitions;this.#metrics=metrics;this.#expires=now+this.#ttl;this.#state='observed';}catch{this.#invalid=Math.min(MAX,this.#invalid+1);this.#clear('invalid');}return this.diagnostics();}
 close(){this.#clear('closed');for(const {name,gauge,callback} of this.#registrations){if(name.startsWith('@'))continue;try{gauge.removeCallback(callback);}catch{this.#failures=Math.min(MAX,this.#failures+1);}}this.#registrations=this.#registrations.filter(x=>x.name.startsWith('@'));}
 diagnostics(){return {schema:PROFILE,state:this.#state,offered:this.#offered,invalid:this.#invalid,callback_failures:this.#failures,observed_epoch_transitions:this.#transitions};}
 snapshot(){try{if(this.#state!=='closed')this.#expire(this.#now());}catch{this.#clear('invalid');}return {schema:PROFILE,state:this.#state,available:this.#metrics!==null,measures:{...(this.#metrics??{})}};}
 bindMeter(meter:Meter){ensure(!this.#bound&&this.#state!=='closed');this.#bound=true;const reference=new WeakRef(this);try{for(const name of [...NAMES,...FLAGS.map(x=>'@'+x)]){const callback=startupCallback(reference,name);const gauge=meter.createObservableGauge('cigar.host.startup.'+(name.startsWith('@')?'available.'+name.slice(1):name),{unit:name==='observed_epoch_transitions'?'{transition}':'1'});this.#registrations.push({name,gauge,callback});gauge.addCallback(callback);}return this.#registrations.map(x=>x.gauge);}catch{this.callbackFailed();throw Error('HostStartupObserverUnavailable');}}
 /** Fixed content-free circuit state; used by weak top-level callbacks only. */
 callbackFailed(){this.#failures=Math.min(MAX,this.#failures+1);this.close();}
}
function startupCallback(reference:WeakRef<StartupLifecycleObserver>,name:string){let busy=false;return(result:ObservableResult)=>{if(busy)return;busy=true;const owner=reference.deref();try{const snapshot=owner?.snapshot()??{state:'closed',available:false,measures:{} as Record<string,number>};let value:number;if(name.startsWith('@'))value=Number(name==='@snapshot'?snapshot.available:snapshot.state===name.slice(1));else{if(!snapshot.available)return;const measurement=snapshot.measures[name];if(typeof measurement!=='number')return;value=measurement;}result.observe(value,{});}catch{owner?.callbackFailed();}finally{busy=false;}};}
export function projectStartupValues(input:unknown){
 const allowed=[...NAMES.map(x=>'cigar.host.startup.'+x),...FLAGS.map(x=>'cigar.host.startup.available.'+x)];
 ensure(input!==null&&typeof input==='object'&&!types.isProxy(input));const proto=Object.getPrototypeOf(input);ensure(proto===Object.prototype||proto===null);const keys=Reflect.ownKeys(input);ensure(keys.length<=allowed.length&&keys.every(k=>typeof k==='string'&&allowed.includes(k)));
 const values=fields(input,keys as string[]);for(const value of Object.values(values))integer(value);
 const flags:Record<string,number>=Object.create(null);for(const x of FLAGS){flags[x]=(values['cigar.host.startup.available.'+x]??0) as number;ensure(flags[x]===0||flags[x]===1);}
 const complete=FLAGS.every(x=>Object.hasOwn(values,'cigar.host.startup.available.'+x));const available=complete&&flags.snapshot===1&&!FLAGS.some(x=>x!=='snapshot'&&flags[x]===1);const measures:Record<string,number>={};if(available)for(const name of NAMES){const key='cigar.host.startup.'+name;if(Object.hasOwn(values,key)){ensure(name==='observed_epoch_transitions'||values[key]===0||values[key]===1);measures[name]=values[key] as number;}}
 return {schema:PROFILE,available,measures,unavailable:NAMES.filter(x=>!Object.hasOwn(measures,x))};
}

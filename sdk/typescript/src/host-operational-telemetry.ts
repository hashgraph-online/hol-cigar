/** Optional latest-value host gauges. No SDK import, native polling or export. */
import {types} from 'node:util';
export const MAX=Number.MAX_SAFE_INTEGER;
export const PROFILE='cigar.host-operational-telemetry.v1';
const TRANSPORT=['connections','inbound_bytes','outbound_bytes'];
const COUNTER=['limit','used','peak','denied'];
const QUEUE=['lanes','host_jobs','host_bytes','agent_jobs','agent_bytes','host_job_limit','host_byte_limit','agent_job_limit','agent_byte_limit'];
const RETAINED=['grants','sources','tickets','proposals','staged_sources','edge_endpoints','ticket_bytes','proposal_bytes','staged_bytes','source_bytes','edge_bytes','retained_limit'];
const CHECKPOINT=['checkpoint_capture_us','checkpoint_encode_us','checkpoint_hash_us','sqlite_statements_us','durable_commit_us','checkpoint_bytes','receipt_bytes','total_commit_path_us','unattributed_us'];
const ROWS=['row_encode_and_hash_us','sqlite_statements_us','durable_commit_us','application_bytes','source_rows_updated','document_rows_updated','receipt_bytes','total_commit_path_us'];
function ensure(condition: unknown): asserts condition {if(!condition)throw new Error('InvalidHostOperationalReply');}
function dataObject(value: unknown,maxKeys=12): Record<string,unknown> {
  ensure(value!==null && typeof value==='object' && !types.isProxy(value));
  const proto=Object.getPrototypeOf(value);ensure(proto===Object.prototype || proto===null);
  const keys=Reflect.ownKeys(value);ensure(keys.length<=maxKeys && keys.every(k=>typeof k==='string'));
  const descriptors=Object.getOwnPropertyDescriptors(value);
  const result:Record<string,unknown>=Object.create(null);
  for(const [key,d] of Object.entries(descriptors)){ensure('value' in d && d.enumerable);result[key]=d.value;}
  return result;
}
function fields(value: unknown,expected: string[]):Record<string,unknown>{
  const result=dataObject(value);const keys=Object.keys(result);
  ensure(keys.length===expected.length && keys.every(k=>expected.includes(k)));return result;
}
function integer(value: unknown):number{ensure(typeof value==='number' && Number.isSafeInteger(value) && value>=0);return value;}
function unit(key:string):string{return key.endsWith('_us')?'us':key.includes('bytes')||key.endsWith('_byte_limit')||key==='retained_limit'?'By':'{item}';}
function transportUnit(lane:string,key:string):string{return key==='denied'?'{event}':lane==='connections'?'{connection}':'By';}
export interface Projection {schema:string;available:{pressure:boolean;storage:boolean;commit:boolean};measures:{name:string;value:number;unit:string}[];}
export function projectHostDiagnostics(pressure:unknown=null,storage:unknown=null):Projection{
  const measures:Projection['measures']=[];
  const add=(name:string,value:unknown,u:string)=>measures.push({name,value:integer(value),unit:u});
  const available={pressure:pressure!==null,storage:storage!==null,commit:false};
  if(pressure!==null){
    const p=fields(pressure,['schema','transport','queue','retained']);ensure(p.schema==='cigar.pressure-diagnostics.v1');
    const transport=fields(p.transport,TRANSPORT);
    for(const lane of TRANSPORT){const v=fields(transport[lane],COUNTER);const limit=integer(v.limit);ensure(integer(v.used)<=limit && integer(v.peak)<=limit);for(const key of COUNTER)add('pressure.transport.'+lane+'.'+key,v[key],transportUnit(lane,key));}
    for(const [group,keys] of [['queue',QUEUE],['retained',RETAINED]] as [string,string[]][]){const v=fields(p[group],keys);for(const key of keys)add('pressure.'+group+'.'+key,v[key],unit(key));}
  }
  if(storage!==null){
    const s=fields(storage,['schema','mode','mutation_and_index_us','last_commit']);ensure(['memory','sqlite-checkpoint.v1','sqlite-rows.v1'].includes(s.mode as string));ensure(s.schema==='cigar.storage-diagnostics.v1');
    add('storage.mutation_and_index_us',s.mutation_and_index_us,'us');
    if(s.last_commit!==null){ensure(s.mode!=='memory');let keys=s.mode==='sqlite-checkpoint.v1'?CHECKPOINT:ROWS;
      const data=dataObject(s.last_commit);if(s.mode==='sqlite-rows.v1' && Object.hasOwn(data,'unattributed_us'))keys=[...ROWS,'unattributed_us'];
      const v=fields(data,keys);for(const key of keys)add('storage.last_commit.'+key,v[key],unit(key));available.commit=true;
    }
  }
  ensure(measures.length<=43);return {schema:PROFILE,available,measures};
}
export function instrumentInventory():[string,string][]{
 const result:[string,string][]=[];
 for(const lane of TRANSPORT)for(const key of COUNTER)result.push(['pressure.transport.'+lane+'.'+key,transportUnit(lane,key)]);
 for(const [group,keys] of [['queue',QUEUE],['retained',RETAINED]] as [string,string[]][])for(const key of keys)result.push(['pressure.'+group+'.'+key,unit(key)]);
 result.push(['storage.mutation_and_index_us','us']);for(const key of new Set([...CHECKPOINT,...ROWS]))result.push(['storage.last_commit.'+key,unit(key)]);return result;
}
export interface ObservableResult {observe(value:number,attributes?:Record<string,string>):void;}
export interface ObservableGauge {addCallback(callback:(result:ObservableResult)=>void):void;removeCallback(callback:(result:ObservableResult)=>void):void;}
export interface Meter {createObservableGauge(name:string,options:{unit:string}):ObservableGauge;}
export class HostOperationalTelemetry {
 private latest:Projection|null=null;private expires=0;private offered=0;private dropped=0;private invalid=0;private failures=0;private closed=false;private busy=false;
 private registrations:{name:string;gauge:ObservableGauge;callback:(result:ObservableResult)=>void}[]=[];
 constructor(meter:Meter,private ttlSeconds=30,private clock:()=>number=()=>performance.now()/1000){
   ensure(Number.isFinite(ttlSeconds)&&ttlSeconds>0&&ttlSeconds<=3600);
   const reference=new WeakRef(this);
   for(const [name,u] of [...instrumentInventory(),...AVAILABILITY.map(n=>['@'+n,'1'] as [string,string])]){
     const callback=gaugeCallback(reference,name);const gauge=meter.createObservableGauge('cigar.host.'+(name.startsWith('@')?'available.'+name.slice(1):name),{unit:u});
     this.registrations.push({name,gauge,callback});gauge.addCallback(callback);
   }
 }
 private clear(){this.dropped=Math.min(MAX,this.dropped+Number(this.latest!==null));this.latest=null;}
 offer(pressure:unknown=null,storage:unknown=null){
   let value:Projection,now:number;
   try{value=projectHostDiagnostics(pressure,storage);now=this.clock();ensure(Number.isFinite(now)&&now>=0);}
   catch{this.offered=Math.min(MAX,this.offered+1);this.invalid=Math.min(MAX,this.invalid+1);this.clear();this.dropped=Math.min(MAX,this.dropped+1);return this.diagnostics();}
   this.offered=Math.min(MAX,this.offered+1);if(this.closed)this.dropped=Math.min(MAX,this.dropped+1);else{this.clear();this.latest=value;this.expires=now+this.ttlSeconds;}return this.diagnostics();
 }
 diagnostics(){return {schema:PROFILE,queued:Number(this.latest!==null),offered:this.offered,dropped:this.dropped,invalid:this.invalid,callback_failures:this.failures,circuit_open:this.closed};}
 close(){this.clear();this.closed=true;for(const {name,gauge,callback} of this.registrations){if(name.startsWith('@'))continue;try{gauge.removeCallback(callback);}catch{this.failures=Math.min(MAX,this.failures+1);}}this.registrations=this.registrations.filter(x=>x.name.startsWith('@'));}
 /** Internal public only for a weak, top-level provider callback. */
 observe(name:string,result:ObservableResult){
   if(this.busy || (this.closed && !name.startsWith('@')))return;this.busy=true;
   try{const now=this.closed?0:this.clock();ensure(Number.isFinite(now)&&now>=0);if(this.latest!==null&&now>=this.expires)this.clear();const latest=this.closed?null:this.latest;
     let value:number;if(name.startsWith('@'))value=availabilityValue(latest,name.slice(1));else{if(latest===null)return;const item=latest.measures.find(x=>x.name===name);if(!item)return;value=item.value;}
     result.observe(value,{});
   }catch{this.failures=Math.min(MAX,this.failures+1);this.clear();this.closed=true;}finally{this.busy=false;}
 }
}
const AVAILABILITY=['pressure','storage','commit','checkpoint','rows','rows_unattributed'];
function availabilityValue(latest:Projection|null,name:string):number{
 if(latest===null)return 0;
 if(['pressure','storage','commit'].includes(name))return Number(latest.available[name as keyof Projection['available']]);
 const names=new Set(latest.measures.map(x=>x.name));
 if(name==='checkpoint')return Number(names.has('storage.last_commit.checkpoint_capture_us'));
 const rows=names.has('storage.last_commit.row_encode_and_hash_us');return Number(rows&&(name==='rows'||names.has('storage.last_commit.unattributed_us')));
}
/** Fail-closed dashboard projection: cumulative storage can retain raw points. */
export function projectCollectedValues(input:unknown){
 const inventory=instrumentInventory();const allowed=new Set([...inventory.map(([n])=>'cigar.host.'+n),...AVAILABILITY.map(n=>'cigar.host.available.'+n)]);
 const values=dataObject(input,allowed.size);ensure(Object.keys(values).every(k=>allowed.has(k)));for(const value of Object.values(values))integer(value);
 const flags:Record<string,boolean>=Object.create(null);for(const key of AVAILABILITY){const v=values['cigar.host.available.'+key]??0;ensure(v===0||v===1);flags[key]=v===1;}
 const commit=flags.storage&&flags.commit&&(flags.checkpoint!==flags.rows);const measures:Projection['measures']=[];const unavailable:string[]=[];
 const checkpointOnly=new Set(CHECKPOINT.filter(k=>!ROWS.includes(k)&&k!=='unattributed_us'));const rowsOnly=new Set(ROWS.filter(k=>!CHECKPOINT.includes(k)));
 for(const [name,u] of inventory){const key='cigar.host.'+name;let live=name.startsWith('pressure.')?flags.pressure:flags.storage;
  if(name.startsWith('storage.last_commit.')){const field=name.split('.').at(-1)!;live=commit;if(checkpointOnly.has(field))live=live&&flags.checkpoint;else if(rowsOnly.has(field))live=live&&flags.rows;else if(field==='unattributed_us')live=live&&(flags.checkpoint||flags.rows_unattributed);}
  if(live&&Object.hasOwn(values,key))measures.push({name,value:values[key] as number,unit:u});else unavailable.push(name);
 }
 return {schema:PROFILE,available:{pressure:flags.pressure,storage:flags.storage,commit},measures,unavailable};
}
function gaugeCallback(reference:WeakRef<HostOperationalTelemetry>,name:string){return (result:ObservableResult)=>{const owner=reference.deref();if(owner)owner.observe(name,result);else if(name.startsWith('@'))result.observe(0,{});};}

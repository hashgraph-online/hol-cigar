/** Actual Node public graph calls. Registration supplies label-blind task ranks;
 * a fresh graph contains only authorized documents before native indexing.
 * Source-contract injection does not establish runtime or tokenizer parity. */
import {createHash} from 'node:crypto';
import {readFileSync,statSync,realpathSync,openSync,writeSync,closeSync,readdirSync} from 'node:fs';
import {pathToFileURL,fileURLToPath} from 'node:url';
import {isAbsolute,join} from 'node:path';
export const METHODS = ['released-014-default','released-014-hook','candidate-015-ranked','flat-lexical'];
export const BASELINE_METHODS = ['released-014-default','released-014-hook','flat-lexical'];
const now = () => process.hrtime.bigint().toString();
const need = (condition, code) => { if (!condition) throw new Error(code); };
export function selectedIds(result) {
  return [...new Set(result.snapshot.blocks.flatMap(block => block.citations.map(c => c.node_id)))].sort();
}
export function lexicalRank(documents, query) {
  const terms = text => text.toLowerCase().match(/[a-z0-9_]+/g) ?? [];
  const queryTerms = [...new Set(terms(query))].sort();
  const counts = documents.map(document => {
    const count = new Map(); for (const term of terms(document.text)) count.set(term,(count.get(term) ?? 0)+1);
    return count;
  });
  const lengths = counts.map(count => [...count.values()].reduce((a,b) => a+b,0));
  const mean = lengths.reduce((a,b) => a+b,0)/Math.max(1,lengths.length);
  const frequencies = new Map(queryTerms.map(term => [term,counts.filter(count => count.has(term)).length]));
  const scores = documents.map((document,index) => {
    let score = 0;
    for (const term of queryTerms) {
      const frequency = counts[index].get(term) ?? 0, df = frequencies.get(term);
      const inverse = Math.log(1+(counts.length-df+.5)/(df+.5));
      score += inverse*frequency*2.2/(frequency+1.2*(.25+.75*lengths[index]/(mean || 1)));
    }
    return {id:document.id,score:Math.floor(score*1_000_000_000+.5)};
  }).filter(row => row.score > 0);
  scores.sort((a,b) => b.score-a.score || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return scores.map(row => row.id);
}
export function hardClosure(workload, task, roots) {
  const allowed = new Set(task.authorized_ids), result = new Set(roots);
  need([...result].every(id => allowed.has(id)), 'DeniedControlRoot');
  let changed = true;
  while (changed) {
    changed = false;
    for (const edge of workload.edges) {
      const directions = edge.kind === 'requires' ? [[edge.from,edge.to]]
        : edge.kind === 'contradicts' ? [[edge.from,edge.to],[edge.to,edge.from]] : [];
      for (const [from,to] of directions) if (result.has(from)) {
        need(allowed.has(to), 'UnavailableHardDependency');
        if (!result.has(to)) { result.add(to); changed = true; }
      }
    }
  }
  return [...result].sort();
}
export async function ingestTask(graph, workload, task, journal) {
  const documents = workload.documents.filter(document => task.authorized_ids.includes(document.id));
  for (const source of [...new Set(documents.map(document => document.source))].sort()) {
    const started_ns = now();
    const result = await graph.replaceSource(source, documents.filter(document => document.source === source));
    journal({stage:'ingest-return', source, started_ns, finished_ns:now(), result});
  }
  const placeholders = [...new Set(workload.edges.flatMap(edge => [edge.from,edge.to])
    .filter(id => !task.authorized_ids.includes(id)))].sort();
  for (const node_id of placeholders) {
    const result = await graph.upsert({id:node_id,source:'denied-placeholder',text:'inert',start_line:1});
    journal({stage:'placeholder-return',node_id,result});
  }
  for (const edge of workload.edges) {
    const result = await graph.link(edge.from, edge.to, edge.kind);
    journal({stage:'link-return', edge, result});
  }
  for (const node_id of placeholders) {
    const result = await graph.remove(node_id);
    need(result === true,'PlaceholderRemovalRequired');
    journal({stage:'placeholder-removed',node_id,result});
  }
}
export async function compileCell(graph, workload, task, method, budget, ranking, journal) {
  need(METHODS.includes(method), 'RegisteredMethodRequired');
  need(Array.isArray(ranking) && ranking.length === new Set(ranking).size
    && ranking.every(id => task.authorized_ids.includes(id)), 'AuthorizedRankRequired');
  const base = {query:task.query,max_tokens:budget,reserve_tokens:0,required:task.required_ids,
    allowed:task.authorized_ids,max_candidates:4096,max_blocks:4096,graph_depth:2,evidence_per_term:1,
    excerpt_mode:'full',policy_revision:'retrieval-study-v1'};
  const trials = [];
  const compile = async request => {
    const started_ns = now();
    try {
      const result = await graph.compile(request);
      const row = {started_ns,finished_ns:now(),status:'ok',error_class:null,error_code:null,request,result};
      trials.push({started_ns,finished_ns:row.finished_ns,status:'ok',error_class:null,error_code:null});
      journal({stage:'compile-return',...row}); return result;
    } catch (error) {
      const row = {started_ns,finished_ns:now(),status:'error',error_class:error.constructor.name,
        error_code:typeof error.code === 'string' ? error.code : null,request};
      trials.push({started_ns,finished_ns:row.finished_ns,status:'error',error_class:row.error_class,error_code:row.error_code});
      journal({stage:'compile-return',...row}); throw error;
    }
  };
  let result;
  if (method === 'flat-lexical') {
    let roots = [...task.required_ids];
    result = await compile({...base,query:roots.length ? '' : 'empty-control',required:roots,
      allowed:roots.length ? task.authorized_ids : []});
    let closure = hardClosure(workload,task,roots);
    need(JSON.stringify(selectedIds(result)) === JSON.stringify(closure), 'FlatRendererClosureMismatch');
    for (const candidate of ranking) {
      if (closure.includes(candidate)) continue;
      const trialRoots = [...roots,candidate];
      let trial;
      try { trial = await compile({...base,query:'',required:trialRoots}); }
      catch (error) { if (['BudgetUnsatisfiable','RequiredUnavailable'].includes(error.code)) continue; throw error; }
      const trialClosure = hardClosure(workload,task,trialRoots);
      need(JSON.stringify(selectedIds(trial)) === JSON.stringify(trialClosure), 'FlatRendererClosureMismatch');
      roots = trialRoots; closure = trialClosure; result = trial;
    }
  } else {
    const request = {...base};
    if (method !== METHODS[0]) request.semantic_candidates = ranking;
    if (method === METHODS[2]) request.selection_policy = 'ranked';
    result = await compile(request);
  }
  return {method,budget,task:task.id,ranking,trials,result,selected_ids:selectedIds(result),
    exact_external_token_check:'pending',release_qualified:false};
}

function bound(record) {
  need(record && Object.keys(record).sort().join(',') === 'bytes,path,sha256'
    && typeof record.path === 'string' && isAbsolute(record.path)
    && Number.isSafeInteger(record.bytes) && record.bytes >= 0 && record.bytes <= 512*1024**2
    && typeof record.sha256 === 'string' && /^[0-9a-f]{64}$/.test(record.sha256),'PlainFileBinding');
  need(!record.path.split('/').some(part => ['.aws','.ssh','.git','.codex','.agents','credentials','secrets'].includes(part)
    || part.startsWith('.env')),'ProtectedInputPathRefused');
  need(realpathSync(record.path) === record.path,'CanonicalBoundFile');
  const before = statSync(record.path,{bigint:true});
  need(before.isFile() && before.size === BigInt(record.bytes),'BoundFileSize');
  const body = readFileSync(record.path), after = statSync(record.path,{bigint:true});
  need(['dev','ino','size','mtimeNs','ctimeNs'].every(key => before[key] === after[key])
    && createHash('sha256').update(body).digest('hex') === record.sha256,'BoundInputChanged');
  return body;
}
function keys(value, expected) {
  need(value && !Array.isArray(value) && typeof value === 'object'
    && Object.keys(value).sort().join(',') === [...expected].sort().join(','),'ClosedLabelBlindRecordRequired');
}
function canonical(value) {
  if (Array.isArray(value)) return `[${value.map(canonical).join(',')}]`;
  if (value && typeof value === 'object') return `{${Object.keys(value).sort()
    .map(key => `${JSON.stringify(key)}:${canonical(value[key])}`).join(',')}}`;
  need(value === null || ['string','boolean'].includes(typeof value)
    || typeof value === 'number' && Number.isFinite(value),'FiniteJsonRequired');
  return JSON.stringify(value);
}
function parseCanonical(body) {
  const text = new TextDecoder('utf-8',{fatal:true}).decode(body), value = JSON.parse(text);
  need(text === `${canonical(value)}\n`,'CanonicalDuplicateFreeJsonRequired');
  return value;
}
export function registeredMethods(registration) {
  const expected = ['schema','workload','treatments','cells','sources','origin_sources','graph_limits',
    'packing','external_counter','eligibility','request_settings','bounds'];
  if (registration.schema === 'cigar.retrieval-registration.v2') expected.push('phase','methods');
  keys(registration,expected);
  if (registration.schema === 'cigar.retrieval-registration.v1') return METHODS;
  need(registration.schema === 'cigar.retrieval-registration.v2'
    && registration.phase === 'baseline-only'
    && canonical(registration.methods) === canonical(BASELINE_METHODS),'BaselinePhaseRequired');
  return BASELINE_METHODS;
}
export function treatmentParity(treatments, methods) {
  keys(treatments,methods);
  for (const method of methods) {
    keys(treatments[method],['python','node']);
    for (const runtime of ['python','node']) {
      const record=treatments[method][runtime];
      keys(record,['sdk_module','sdk_root','sdk_files','worker','runtime']);
      need(typeof record.sdk_root === 'string' && isAbsolute(record.sdk_root)
        && Array.isArray(record.sdk_files) && record.sdk_files.length > 0
        && record.sdk_files.length <= 10000,'SdkClosureBound');
    }
  }
  for (const runtime of ['python','node']) for (const method of ['released-014-hook','flat-lexical']) {
    need(canonical(treatments[method][runtime]) === canonical(treatments['released-014-default'][runtime]),
      'SameReleasedRendererRequired');
  }
}
export function originalCellOrder(tasks,methods,seed) {
  need(Number.isSafeInteger(seed) && seed >= 0 && seed < 2**32,'OrderSeed');
  // CPython Random's integer-seed MT19937/init_by_array and getrandbits-based
  // Fisher-Yates shuffle. This is deterministic matrix ordering, not crypto.
  const mt=new Uint32Array(624); mt[0]=19650218;
  for(let i=1;i<624;i++) mt[i]=(Math.imul(1812433253,mt[i-1]^(mt[i-1]>>>30))+i)>>>0;
  let i=1;
  for(let k=624;k>0;k--) {
    mt[i]=((mt[i]^Math.imul(mt[i-1]^(mt[i-1]>>>30),1664525))+seed)>>>0;
    if(++i>=624){mt[0]=mt[623];i=1;}
  }
  for(let k=623;k>0;k--) {
    mt[i]=((mt[i]^Math.imul(mt[i-1]^(mt[i-1]>>>30),1566083941))-i)>>>0;
    if(++i>=624){mt[0]=mt[623];i=1;}
  }
  mt[0]=0x80000000;let cursor=624;
  const word=()=>{
    if(cursor>=624){
      for(let j=0;j<624;j++){
        const y=(mt[j]&0x80000000)|(mt[(j+1)%624]&0x7fffffff);
        mt[j]=(mt[(j+397)%624]^(y>>>1)^((y&1)?0x9908b0df:0))>>>0;
      }
      cursor=0;
    }
    let y=mt[cursor++];y^=y>>>11;y^=(y<<7)&0x9d2c5680;y^=(y<<15)&0xefc60000;y^=y>>>18;
    return y>>>0;
  };
  const below=n=>{const bits=32-Math.clz32(n);let value;do{value=word()>>>(32-bits);}while(value>=n);return value;};
  const cells=[];
  for(const task of tasks) for(const method of methods) for(const budget of [512,2048,4096])
    for(const runtime of ['python','node']) cells.push({task:task.id,method,budget,runtime});
  for(let j=cells.length-1;j>0;j--){const k=below(j+1);[cells[j],cells[k]]=[cells[k],cells[j]];}
  return cells;
}
export async function main() {
  const chunks = []; let bytes = 0;
  for await (const chunk of process.stdin) { bytes += chunk.length; need(bytes <= 16384,'ActorEnvelopeBound'); chunks.push(chunk); }
  const envelope = parseCanonical(Buffer.concat(chunks));
  keys(envelope,['schema','registration','cell','output']);
  need(envelope.schema === 'cigar.retrieval-cell-envelope.v1' && Number.isSafeInteger(envelope.cell),'CellEnvelope');
  const registrationBody = bound(envelope.registration);
  need(registrationBody.length <= 4*1024**2,'RegistrationBound');
  const registration = parseCanonical(registrationBody);
  const methods=registeredMethods(registration);
  treatmentParity(registration.treatments,methods);
  need(registration.packing === 'greedy-skip-optional.v1','ProspectiveRegistrationRequired');
  need(canonical(registration.request_settings) === canonical({reserve_tokens:0,max_candidates:4096,max_blocks:4096,
    graph_depth:2,evidence_per_term:1,excerpt_mode:'full',policy_revision:'retrieval-study-v1'})
    && canonical(registration.bounds) === canonical({event_row_bytes:8*1024**2,event_journal_bytes:256*1024**2,
      actor_stdout_bytes:16*1024**2,actor_stderr_bytes:1024**2,cell_timeout_seconds:300})
    && canonical(registration.graph_limits) === canonical({max_documents:8192,max_document_bytes:1024**2,
      max_total_bytes:64*1024**2,max_edges:65536,max_edges_per_document:4096,cache_entries:1,cache_text_bytes:4*1024**2}),
    'RegisteredProfileRequired');
  need(Array.isArray(registration.sources) && registration.sources.length <= 64,'SourceClosureBound');
  for (const source of registration.sources) bound(source);
  need(registration.sources.some(source => source.path === fileURLToPath(import.meta.url)),'ExecutingActorBinding');
  const workloadBody = bound(registration.workload);
  need(workloadBody.length <= 64*1024**2,'WorkloadBound');
  const workload = parseCanonical(workloadBody);
  keys(workload,['schema','documents','edges','tasks']);
  need(workload.schema === 'cigar.retrieval-workload.v1' && Array.isArray(workload.tasks)
    && workload.tasks.length <= 4096 && Array.isArray(workload.documents)
    && workload.documents.length <= 8192 && Array.isArray(workload.edges)
    && workload.edges.length <= 65536,'WorkloadBounds');
  const ids = new Set(), identifier = value => typeof value === 'string' && /^[a-z][a-z0-9-]{0,95}$/.test(value);
  for (const document of workload.documents) {
    keys(document,['id','source','text','start_line']);
    need(identifier(document.id) && identifier(document.source) && !ids.has(document.id)
      && typeof document.text === 'string' && Buffer.byteLength(document.text) > 0
      && Buffer.byteLength(document.text) <= 1024**2 && Number.isSafeInteger(document.start_line)
      && document.start_line >= 1 && document.start_line <= 2**32-1,'OriginalDocumentRequired'); ids.add(document.id);
  }
  for (const edge of workload.edges) {
    keys(edge,['from','to','kind']);
    need(ids.has(edge.from) && ids.has(edge.to) && edge.from !== edge.to
      && ['requires','contradicts','supports','related'].includes(edge.kind),'GraphEdgeRequired');
  }
  const taskIds = new Set();
  for (const task of workload.tasks) {
    keys(task,['id','domain','query','authorized_ids','required_ids']);
    need(identifier(task.id) && !taskIds.has(task.id) && ['scientific','code','business'].includes(task.domain)
      && typeof task.query === 'string' && Buffer.byteLength(task.query) <= 8192,'LabelBlindTaskRequired');
    for (const field of ['authorized_ids','required_ids']) need(Array.isArray(task[field]) && task[field].length <= 4096
      && task[field].length === new Set(task[field]).size && task[field].every(id => ids.has(id)),'TaskDocumentInventory');
    need(task.required_ids.every(id => task.authorized_ids.includes(id)),'RequiredScope'); taskIds.add(task.id);
  }
  need(Array.isArray(registration.cells) && envelope.cell >= 0 && envelope.cell < registration.cells.length,'CellIndex');
  const cellKeys = new Set();
  for (const entry of registration.cells) {
    keys(entry,['task','method','budget','runtime']);
    need(taskIds.has(entry.task) && methods.includes(entry.method) && [512,2048,4096].includes(entry.budget)
      && ['python','node'].includes(entry.runtime),'RegisteredMatrixCell');
    const key = `${entry.task}/${entry.method}/${entry.budget}/${entry.runtime}`;
    need(!cellKeys.has(key),'UniqueMatrixCell'); cellKeys.add(key);
  }
  need(cellKeys.size === workload.tasks.length*methods.length*3*2
    && new Set(workload.tasks.map(task => task.domain)).size === 3,'CompleteMatrixRequired');
  need(canonical(registration.cells) === canonical(originalCellOrder(workload.tasks,methods,
    registration.eligibility.order_seed)),'OriginalMatrixOrderRequired');
  const cell = registration.cells[envelope.cell]; keys(cell,['task','method','budget','runtime']);
  need(cell.runtime === 'node' && methods.includes(cell.method) && [512,2048,4096].includes(cell.budget),'NodeCellRequired');
  const treatment = registration.treatments[cell.method].node;
  keys(treatment,['sdk_module','sdk_root','sdk_files','worker','runtime']);
  bound(treatment.runtime); need(realpathSync(process.execPath) === treatment.runtime.path,'ExecutingRuntimeBinding');
  need(Array.isArray(treatment.sdk_files) && treatment.sdk_files.length <= 10000,'SdkClosureBound');
  need(isAbsolute(treatment.sdk_root) && realpathSync(treatment.sdk_root) === treatment.sdk_root,'CanonicalSdkRoot');
  const members = [], pending = [treatment.sdk_root]; let total = 0, directories = 0;
  while (pending.length) {
    const directory = pending.pop(); directories++;
    need(directories <= 20000,'SdkClosureBound');
    for (const entry of readdirSync(directory,{withFileTypes:true})) {
      need(!entry.isSymbolicLink(),'SdkSymlinkRefused');
      const path = join(directory,entry.name);
      if (entry.isDirectory()) pending.push(path);
      else { need(entry.isFile(),'SdkRegularFileRequired'); members.push(path); total += statSync(path).size;
        need(members.length <= 10000 && total <= 1024**3,'SdkClosureBound'); }
    }
  }
  need(JSON.stringify(members.sort()) === JSON.stringify(treatment.sdk_files.map(record => record.path).sort()),'SdkMembershipChanged');
  for (const record of treatment.sdk_files) bound(record);
  bound(treatment.sdk_module); bound(treatment.worker);
  need(isAbsolute(envelope.output) && realpathSync(envelope.output) === envelope.output
    && readdirSync(envelope.output).length === 0,'PrivateEmptyCellDirectory');
  const task = workload.tasks.find(task => task.id === cell.task); need(task,'RegisteredTask');
  const module = await import(pathToFileURL(treatment.sdk_module.path).href);
  const stream = openSync(join(envelope.output,'events.jsonl'),'wx',0o600);
  let journalBytes = 0;
  const journal = row => {
    const body = Buffer.from(`${JSON.stringify(row)}\n`);
    need(body.length <= 8*1024**2 && journalBytes+body.length <= 256*1024**2,'EventJournalBound');
    writeSync(stream,body); journalBytes += body.length;
  };
  let graph = null, observation = null, primary_error = null, cleanup_error = null;
  try {
    const started_ns = now();
    graph = await module.LocalContextGraph.create('retrieval-study',{workerPath:treatment.worker.path,
      timeoutMs:30000,limits:registration.graph_limits});
    journal({stage:'created',started_ns,finished_ns:now(),worker_pid:graph.channel.child.pid});
    if (cell.method === 'candidate-015-ranked') {
      const capabilities = graph.capabilities(); journal({stage:'capabilities',result:capabilities});
      need(capabilities.features.includes('selection_policy.ranked.v1'),'RankedCapabilityRequired');
    }
    await ingestTask(graph,workload,task,journal);
    const documents = workload.documents.filter(document => task.authorized_ids.includes(document.id));
    const ranking_started_ns = now();
    const ranking = cell.method === METHODS[0] ? [] : lexicalRank(documents,task.query);
    const ranking_finished_ns = now();
    observation = await compileCell(graph,workload,task,cell.method,cell.budget,ranking,journal);
    observation.ranking_started_ns = ranking_started_ns;
    observation.ranking_finished_ns = ranking_finished_ns;
  } catch (error) { primary_error = {class:error.constructor.name,code:typeof error.code === 'string' ? error.code : null}; }
  finally {
    if (graph) { try { await graph.close(); } catch (error) { cleanup_error = {class:error.constructor.name}; } }
    closeSync(stream);
  }
  process.stdout.write(`${JSON.stringify({schema:'cigar.retrieval-cell.v1',observation,primary_error,cleanup_error,release_qualified:false})}\n`);
  if (primary_error || cleanup_error) process.exitCode = 1;
}
if (process.argv[1] && fileURLToPath(import.meta.url) === realpathSync(process.argv[1])) {
  await main();
}

/** Optional bounded offline lexical ranks. The application supplies authorized inputs. */
import { LocalContextError } from "./context.js";
import type { LocalDocument } from "./context-types.js";

export interface LexicalCandidates {
  readonly schema: "cigar.lexical-candidates.v1";
  readonly tokenizer: "ascii-words.v1";
  readonly candidates: readonly string[];
  readonly indexed_documents: number;
  readonly indexed_bytes: number;
}
function invalid(): never { throw new LocalContextError("InvalidInput"); }
function bytes(text: string, maximum: number): number {
  if (typeof text !== "string" || !text.isWellFormed()) invalid();
  if (text.length > maximum) throw new LocalContextError("LimitExceeded");
  const count = Buffer.byteLength(text,"utf8");
  if (count > maximum) throw new LocalContextError("LimitExceeded");
  return count;
}
/** BM25 k1=1.2/b=0.75 with authorized statistics, ASCII words and deterministic score bins. */
export function lexicalCandidates(query: string, documents: readonly LocalDocument[],
  options: { allowedSources: readonly string[]; maxCandidates?: number },
): LexicalCandidates {
  bytes(query,8192);
  const limit = options.maxCandidates ?? 256;
  if (!Number.isSafeInteger(limit) || limit < 1 || limit > 4096) invalid();
  if (!Array.isArray(documents) || documents.length > 100_000 || !Array.isArray(options.allowedSources) || options.allowedSources.length > 4096)
    throw new LocalContextError("LimitExceeded");
  for (const source of options.allowedSources) {
    if (typeof source !== "string" || !source) invalid(); bytes(source,4096);
  }
  const allowed = new Set(options.allowedSources);
  const terms = Array.from(new Set(Array.from(query.matchAll(/[A-Za-z0-9_]+/g),(match)=>match[0].toLowerCase()))).sort();
  if (terms.length > 64) throw new LocalContextError("LimitExceeded");
  const corpus: { id:string; counts:Map<string,number>; length:number }[] = [];
  const seen = new Set<string>(); const frequencies = new Map<string,number>();
  let totalBytes = 0; let totalTerms = 0;
  for (const document of documents) {
    if (!document || typeof document.source !== "string") invalid();
    // Filter before reading text/ID, tokenizing or affecting corpus statistics.
    if (!allowed.has(document.source)) continue;
    if (typeof document.id !== "string" || !/^[\x21-\x7e]{1,128}$/.test(document.id) || seen.has(document.id)) invalid();
    totalBytes += bytes(document.text,1024*1024);
    if (totalBytes > 64*1024*1024) throw new LocalContextError("LimitExceeded");
    const counts = new Map<string,number>(); let length = 0;
    for (const match of document.text.matchAll(/[A-Za-z0-9_]+/g)) {
      length++; totalTerms++;
      if (totalTerms > 2_000_000) throw new LocalContextError("LimitExceeded");
      const term = match[0].toLowerCase();
      if (terms.includes(term)) counts.set(term,(counts.get(term) ?? 0)+1);
    }
    seen.add(document.id);
    for (const term of counts.keys()) frequencies.set(term,(frequencies.get(term) ?? 0)+1);
    corpus.push({id:document.id,counts,length});
  }
  const n = corpus.length; const average = n ? totalTerms/n : 0;
  const ranks: { score:number; id:string }[] = [];
  for (const document of corpus) {
    let score = 0;
    for (const term of terms) {
      const frequency = document.counts.get(term) ?? 0;
      if (frequency) {
        const df = frequencies.get(term)!;
        const inverse = Math.log(1+(n-df+0.5)/(df+0.5));
        score += inverse*frequency*2.2/(frequency+1.2*(0.25+0.75*document.length/average));
      }
    }
    if (score > 0) ranks.push({score:Math.floor(score*1_000_000_000+0.5),id:document.id});
  }
  ranks.sort((a,b)=>b.score-a.score || (a.id < b.id ? -1 : a.id > b.id ? 1 : 0));
  return { schema:"cigar.lexical-candidates.v1", tokenizer:"ascii-words.v1",
    candidates:ranks.slice(0,limit).map((value)=>value.id), indexed_documents:n, indexed_bytes:totalBytes };
}

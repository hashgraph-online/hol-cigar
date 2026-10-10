import {createHash} from 'node:crypto';

// The native Document serde order is id, source, text, start_line. This oracle
// deliberately supports only this diagnostic's ASCII single-line fixture.
export function documentDigest(document) {
  const value = {id: document.id, source: document.source, text: document.text, start_line: document.start_line ?? 1};
  if (![value.id, value.source, value.text].every(x => typeof x === 'string' && /^[\x20-\x7e]+$/.test(x)) ||
      !Number.isSafeInteger(value.start_line) || value.start_line < 1) throw Error('RegisteredAsciiFixtureRequired');
  return createHash('sha256').update('cigar.document.v1\0').update(JSON.stringify(value)).digest('hex');
}

export function validCitation(document, citation) {
  const start = document.start_line ?? 1;
  return citation.document_digest === documentDigest(document) && citation.start_line === start && citation.end_line === start;
}

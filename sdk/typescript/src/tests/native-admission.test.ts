import {strict as assert} from "node:assert";
import {test} from "node:test";
import {nativeCanonical, nativeDecode, nativeWireDecode} from "../native-admission.js";

test("Unicode values have ROOT ASCII canonical bytes",()=>{
  const value={z:"/tmp/路径",a:"café 🦀"};
  const expected=Buffer.from(String.raw`{"a":"caf\u00e9 \ud83e\udd80","z":"/tmp/\u8def\u5f84"}`+"\n","ascii");
  assert.deepEqual(nativeCanonical(value),expected);
  assert.deepEqual(nativeDecode(expected),value);
});
test("duplicate native wire and nonfinite canonical values are refused",()=>{
  assert.throws(()=>nativeWireDecode(Buffer.from('{"pid":1,"pid":2}\n')));
  assert.throws(()=>nativeDecode(Buffer.from('{"pid":NaN}\n')));
});

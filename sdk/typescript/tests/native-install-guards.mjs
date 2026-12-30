// Pure production-check guards; no SDK, filesystem, native or package execution.
import assert from "node:assert/strict";
const platforms=new Set(["darwin-arm64","darwin-x64","linux-x64-gnu","linux-arm64-gnu","linux-x64-musl","linux-arm64-musl","win32-x64"]);
/** Exact unchanged package engine contract: >=24.22.1 <25; qualification remains separate. */
export function assertMinimumNode(version) {
 assert.equal(typeof version,"string","invalid runtime version");
 assert.ok(version.length<=32&&/^(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)\.(0|[1-9][0-9]*)$/.test(version),"invalid runtime version");
 const [major,minor,patch]=version.split(".").map(Number);
 assert.ok([major,minor,patch].every(Number.isSafeInteger),"invalid runtime version");
 assert.ok(major===24&&(minor>22||(minor===22&&patch>=1)),"Node runtime is outside package engines");
}
/** Tar and installed modes must permit their owner to execute declared POSIX workers. */
export function assertWorkerMode(platform,mode) {
 assert.ok(typeof platform==="string"&&platforms.has(platform),"unknown worker platform");
 assert.ok(Number.isSafeInteger(mode)&&mode>=0&&mode<=0o7777,"invalid worker mode");
 if(platform!=="win32-x64")assert.ok(mode&0o100,"POSIX worker lacks owner execute");
}

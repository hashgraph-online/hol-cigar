/** Benchmark-local distinct ESM module graphs; no core-version mutation. */
import {realpathSync,statSync} from 'node:fs';
import {isAbsolute,join} from 'node:path';
import {pathToFileURL} from 'node:url';
export const SCHEMA='cigar.store-authority-upgrade.v1';
function directory(path){
 if(typeof path!=='string'||!isAbsolute(path)||realpathSync(path)!==path||!statSync(path).isDirectory())throw Error('AuthorityUpgradeCanonicalSdk');
 return path;
}
export function configuration(value,target){
 if(value===null||typeof value!=='object'||Array.isArray(value)||Object.keys(value).sort().join(',')!=='activation_core_version,schema,source_core_version,source_sdk'
  ||value.schema!==SCHEMA||!['0.14.0','0.15.0'].includes(value.source_core_version)||value.activation_core_version!=='0.15.0')throw Error('AuthorityUpgradeProfile');
 directory(target);return {root:directory(value.source_sdk),version:value.source_core_version};
}
export async function loadSdk(root,version){
 directory(root);if(!['0.14.0','0.15.0'].includes(version))throw Error('AuthorityUpgradeCoreIdentity');
 const runtime=await import(pathToFileURL(realpathSync(join(root,'local-runtime.js'))).href);
 if(runtime.LOCAL_CONTEXT_CORE_VERSION!==version)throw Error('AuthorityUpgradeCoreIdentity');
 const api=await import(pathToFileURL(realpathSync(join(root,'context-api.js'))).href);
 for(const name of ['LocalContextBroker','LocalContextClient','LocalBrokerConnection'])if(typeof api[name]!=='function')throw Error('AuthorityUpgradeSdkExports');
 return api;
}

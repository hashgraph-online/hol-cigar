// Exact opt-in registration fields; legacy constructors keep their defaults.
export const checkpointExecutionSchema = "cigar.acceptance-execution-registration.v6";
export const combinedExecutionSchema = "cigar.acceptance-execution-registration.v7";
export const combinedProfile = "compact-copy-maintenance-resume.v4";
export function storageOptions(manifest) {
  if (![checkpointExecutionSchema, combinedExecutionSchema].includes(manifest.schema)) {
    if (Object.hasOwn(manifest, "store_max_checkpoint_bytes")) throw new Error("LegacyCheckpointOverrideRefused");
    return {max_database_bytes: manifest.store_max_database_bytes};
  }
  const checkpoint = manifest.store_max_checkpoint_bytes, database = manifest.store_max_database_bytes;
  if (!Number.isSafeInteger(checkpoint) || checkpoint < 1024 || checkpoint > 512 * 1024 ** 2) throw new Error("RegisteredNativeCheckpointBoundRequired");
  if (!Number.isSafeInteger(database) || database < 4096 || database > 1024 ** 3) throw new Error("RegisteredNativeDatabaseBoundRequired");
  if (database < 2 * checkpoint + 65536) throw new Error("RegisteredCheckpointDatabaseCompatibilityRequired");
  if (manifest.schema === combinedExecutionSchema) {
    if (manifest.schedule_profile !== combinedProfile) throw new Error("CombinedCheckpointCompactionProfileRequired");
    if (!manifest.compactor || !Number.isSafeInteger(manifest.compactor.max_checkpoint_bytes) || manifest.compactor.max_checkpoint_bytes !== checkpoint) throw new Error("RegisteredCompactorCheckpointJoinRequired");
  }
  return {max_database_bytes: database, max_checkpoint_bytes: checkpoint};
}
export function storageContract(manifest) {
  if (![checkpointExecutionSchema, combinedExecutionSchema].includes(manifest.schema)) {
    storageOptions(manifest);
    return null;
  }
  return {schema: "cigar.registered-native-checkpoint-contract.v1", ...storageOptions(manifest)};
}

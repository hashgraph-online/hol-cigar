import assert from "node:assert/strict";
import test from "node:test";
import {checkpointExecutionSchema, storageOptions, storageContract} from "./durable_acceptance_checkpoint_contract.mjs";

test("legacy constructors retain omitted checkpoint default", () => {
  for (const schema of ["cigar.acceptance-execution-registration.v3", "cigar.acceptance-execution-registration.v5"]) {
    const manifest = {schema, store_max_database_bytes: 4096};
    assert.deepEqual(storageOptions(manifest), {max_database_bytes: 4096});
    assert.equal(storageContract(manifest), null);
    assert.throws(() => storageOptions({...manifest, store_max_checkpoint_bytes: 1024}), /LegacyCheckpointOverrideRefused/);
  }
});

test("exact native minimum passes and one byte below refuses", () => {
  for (const checkpoint of [1024, 1024 ** 2, 512 * 1024 ** 2 - 32768]) {
    const minimum = 2 * checkpoint + 65536;
    const manifest = {schema: checkpointExecutionSchema, store_max_database_bytes: minimum, store_max_checkpoint_bytes: checkpoint};
    assert.deepEqual(storageOptions(manifest), {max_database_bytes: minimum, max_checkpoint_bytes: checkpoint});
    assert.throws(() => storageOptions({...manifest, store_max_database_bytes: minimum - 1}), /RegisteredCheckpointDatabaseCompatibilityRequired/);
  }
});

test("checkpoint scalar bounds and missing fields refuse", () => {
  for (const value of [true, 1023, 512 * 1024 ** 2 + 1, "1024", null, undefined, NaN, Infinity]) {
    assert.throws(() => storageOptions({schema: checkpointExecutionSchema, store_max_database_bytes: 1024 ** 3, store_max_checkpoint_bytes: value}), /RegisteredNativeCheckpointBoundRequired/);
  }
});

test("database scalar bounds refuse and contract preserves exact pair", () => {
  for (const value of [true, 4095, 1024 ** 3 + 1, "67584", null, undefined, NaN, Infinity]) {
    assert.throws(() => storageOptions({schema: checkpointExecutionSchema, store_max_database_bytes: value, store_max_checkpoint_bytes: 1024}), /RegisteredNativeDatabaseBoundRequired/);
  }
  assert.deepEqual(storageContract({schema: checkpointExecutionSchema, store_max_database_bytes: 67584, store_max_checkpoint_bytes: 1024}),
    {schema: "cigar.registered-native-checkpoint-contract.v1", max_database_bytes: 67584, max_checkpoint_bytes: 1024});
});

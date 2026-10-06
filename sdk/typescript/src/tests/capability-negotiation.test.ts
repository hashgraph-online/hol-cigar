import assert from "node:assert/strict";
import test from "node:test";
import {LocalBrokerConnection, LocalBrokerError, LocalContextBroker, LocalContextClient} from "../context-api.js";

test("native host declaration and unknown v1 preserve authority", async () => {
  await using broker = await LocalContextBroker.create("negotiation", process.env.CIGAR_TEST_WORKER ? {workerPath: process.env.CIGAR_TEST_WORKER} : {});
  const connection = await broker.grant({id: "agent", allowed_sources: ["docs"], policy_revision: "one"});
  const supported = broker.capabilities().capabilities.includes("agent_capabilities.v1");
  assert.equal(connection.agentCapabilitiesSupported, supported);
  assert.deepEqual(Object.keys(connection.export()), ["schema", "host", "port", "epoch", "secret"]);
  const restored = LocalBrokerConnection.fromConfig(connection.exportNegotiated());
  assert.equal(restored.agentCapabilitiesSupported, supported);
  const unknown = LocalBrokerConnection.fromConfig(connection.export());
  assert.equal(unknown.agentCapabilitiesSupported, null);
  const client = new LocalContextClient(restored);
  if (supported) {
    assert.ok((await client.capabilities()).includes("selection_policy.ranked.v1"));
    assert.ok((await new LocalContextClient(unknown).capabilities()).includes("selection_policy.ranked.v1"));
  } else {
    await assert.rejects(client.capabilities(), e => e instanceof LocalBrokerError && e.code === "IncompatibleWorker" && e.dispatched === false);
    await assert.rejects(new LocalContextClient(unknown).capabilities(), e => e instanceof LocalBrokerError && e.code === "Transport" && e.dispatched === null);
  }
  assert.equal(client.diagnostics().pending, 0);
  await broker.revoke("agent");
  const config = connection.export();
  const forged = new LocalBrokerConnection(config.port, config.epoch, config.secret, true);
  await assert.rejects(new LocalContextClient(forged).capabilities(), e => e instanceof LocalBrokerError && e.code === "Transport" && e.dispatched === false);
});

for (const declaration of [null, true, false]) test(`profile roundtrip ${declaration}`, () => {
  const connection = new LocalBrokerConnection(1234, "a".repeat(64), "b".repeat(64), declaration);
  assert.deepEqual(connection.export(), {schema: "cigar.broker-client.v1", host: "127.0.0.1", port: 1234, epoch: "a".repeat(64), secret: "b".repeat(64)});
  assert.equal(LocalBrokerConnection.fromConfig(connection.exportNegotiated()).agentCapabilitiesSupported, declaration);
  assert.equal(LocalBrokerConnection.fromConfig(connection.export()).agentCapabilitiesSupported, null);
  assert.ok(!JSON.stringify(connection).includes("b".repeat(64)));
});
for (const bad of [1, "false", [], {}]) test(`malformed declaration ${JSON.stringify(bad)}`, () => {
  const config = {...new LocalBrokerConnection(1234, "a".repeat(64), "b".repeat(64)).exportNegotiated(), agent_capabilities_supported: bad};
  assert.throws(() => LocalBrokerConnection.fromConfig(config as never), e => e instanceof LocalBrokerError && e.code === "InvalidInput");
});

import {createRequire} from "node:module";
import type {TelemetryMeter} from "../../telemetry.js";
const {MeterProvider} = createRequire(process.env.CIGAR_TEST_OTEL_PACKAGE ?? new URL("../../../package.json",import.meta.url))(
  "@opentelemetry/sdk-metrics") as typeof import("@opentelemetry/sdk-metrics");
export function createTelemetryMeter(resource:Readonly<Record<string,string>>):TelemetryMeter {
  if (Object.keys(resource).sort().join(",") !== "runtime_version,sdk_language,sdk_version") throw new Error("private");
  return new MeterProvider().getMeter("cigar.client",resource.sdk_version);
}

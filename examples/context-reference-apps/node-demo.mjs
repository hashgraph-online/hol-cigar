/** Installed-package launcher. Copy this file and the public fixture outside the checkout. */
import {readFileSync} from "node:fs";
import {runReferenceApp} from "@hol-org/cigar/examples/reference-apps";

const [application,fixturePath,...extra]=process.argv.slice(2);
if(!["department","engineering","launch"].includes(application??"") || !fixturePath || extra.length)
  throw new Error("Usage: node node-demo.mjs department|engineering|launch fixture.json");
const payload=readFileSync(fixturePath);
if(payload.length>65536) throw new Error("fixture exceeds limit");
console.log(JSON.stringify(await runReferenceApp(application,JSON.parse(payload.toString("utf8")))));

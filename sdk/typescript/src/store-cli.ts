#!/usr/bin/env node
import { runStoreCommand } from "./store-tools.js";

process.exitCode = await runStoreCommand(process.argv.slice(2));

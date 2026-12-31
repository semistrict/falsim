import assert from "node:assert/strict";
import { GuestClient, sim } from "./guest/index.js";

const client = new GuestClient();
const id = await client.invoke("key", "write", "committed");
await client.complete(id, "ok");
await client.owner("key", "peer", 1);
await client.signal("written");
await client.waitRecovery();
await assert.rejects(sim.setBuggify(true), /cannot inject faults during recovery/);
await client.observe("key", "committed");
await client.verified();

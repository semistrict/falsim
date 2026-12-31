// Run with npx falsim run examples/cassandra-accord/index.ts
import { defineWorkload } from "falsim";
import compose from "./compose.yaml";

// The client VM seeds the bank, forks the cluster and tests each fault scenario.
export default defineWorkload({ compose });

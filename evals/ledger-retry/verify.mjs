import { Cluster } from "../../sdk/ts/sdk/dist/index.js";

const [cluster, plan, output] = process.argv.slice(2);
const sim = new Cluster({ dedicated: true });
try {
  console.log(JSON.stringify(await sim.trace(output, { cluster, plan })));
} finally {
  await sim.close();
}

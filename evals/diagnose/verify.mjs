import { Cluster } from "../../sdk/ts/sdk/dist/index.js";

const [cluster, step, pid, output, artifact, ...argv] = process.argv.slice(2);
const sim = new Cluster({ dedicated: true });
try {
  const report = await sim.diagnose(output, {
    cluster,
    step: Number(step),
    pid: Number(pid),
    argv,
    artifacts: [artifact],
    timeoutMs: 30000,
  });
  console.log(JSON.stringify(report));
} finally {
  await sim.close();
}

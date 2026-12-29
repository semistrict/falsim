import { GuestError, sim, signal } from "./guest/index.js";

async function main() {
  let statusCode = 0;
  try {
    await sim.status();
  } catch (err) {
    if (err instanceof GuestError) {
      statusCode = err.status ?? 0;
    }
  }
  let forkCode = 0;
  try {
    await sim.fork(["nope"]);
  } catch (err) {
    if (err instanceof GuestError) {
      forkCode = err.status ?? 0;
    }
  }
  await signal("service-checked", { statusCode, forkCode });
  // Stay alive while driver runs tests.
  await new Promise((resolve) => setTimeout(resolve, 60_000));
}

main().catch((err) => {
  console.error(err);
  process.exit(1);
});

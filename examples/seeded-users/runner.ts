import assert from "node:assert/strict";
import { setTimeout as sleep } from "node:timers/promises";
import fc from "fast-check";
import { sim } from "falsim/guest";

const users = [
  { id: "alice", role: "admin", balance: 500 },
  { id: "bob", role: "member", balance: 400 },
  { id: "carol", role: "member", balance: 300 },
  { id: "dave", role: "member", balance: 200 },
  { id: "eve", role: "viewer", balance: 100 },
];
const initialTotal = users.reduce((sum, user) => sum + user.balance, 0);
type User = (typeof users)[number];

async function request(method: string, path: string, body?: unknown) {
  return fetch(`http://api:3000${path}`, {
    method,
    headers: { "Content-Type": "application/json" },
    body: JSON.stringify(body),
    signal: AbortSignal.timeout(10_000),
  });
}

async function list(): Promise<User[]> {
  const res = await request("GET", "/users");
  assert.equal(res.status, 200);
  return ((await res.json()) as { users: User[] }).users;
}

async function seed() {
  for (const user of users) {
    assert.equal((await request("POST", "/users", user)).status, 201);
  }
}

const deadline = performance.now() + 20_000;
while (true) {
  try {
    assert.deepEqual(await list(), []);
    break;
  } catch (err) {
    if (!(err instanceof TypeError) || performance.now() >= deadline) throw err;
    await sleep(50);
  }
}
await seed();

const { branch } = await sim.fork(["edit", "baseline", "transfer", "delete", "property"], {
  name: "seeded-users",
});

if (branch === "edit") {
  const patch = await request("PATCH", "/users/alice", { role: "superadmin" });
  assert.equal(patch.status, 200);
  assert.equal(((await patch.json()) as User).role, "superadmin");
  const del = await request("DELETE", "/users/bob");
  assert.equal(del.status, 200);
  assert.deepEqual(await del.json(), { deleted: true });
  assert.equal((await request("GET", "/users/bob")).status, 404);
} else if (branch === "baseline") {
  assert.deepEqual(
    (await list()).map(({ id, role, balance }) => ({ id, role, balance })),
    users,
  );
} else if (branch === "transfer") {
  const tx = { from: "alice", to: "eve", amount: 150 };
  assert.equal((await request("POST", "/transfer", tx)).status, 200);
  const eve = await request("GET", "/users/eve");
  assert.equal(eve.status, 200);
  assert.equal(((await eve.json()) as User).balance, 250);
} else if (branch === "delete") {
  assert.equal((await request("DELETE", "/users/eve")).status, 200);
  assert.equal((await request("GET", "/users/eve")).status, 404);
} else {
  assert.equal(branch, "property");
  const account = fc.constantFrom(...users.map((user) => user.id));
  const transfer = fc.record({
    from: account,
    to: account,
    amount: fc.integer({ min: 1, max: 250 }),
  });
  const transfers = fc.array(transfer, { minLength: 1, maxLength: 6 });
  await fc.assert(
    fc.asyncProperty(transfers, (trial) =>
      sim.fork(async () => {
        assert.deepEqual(
          (await list()).map(({ balance }) => balance),
          users.map(({ balance }) => balance),
        );
        for (const tx of trial) {
          const res = await request("POST", "/transfer", tx);
          assert.ok([200, 400].includes(res.status), `transfer returned ${res.status}`);
        }
        const after = await list();
        assert.equal(
          after.reduce((sum, user) => sum + user.balance, 0),
          initialTotal,
        );
        for (const user of after) assert.ok(user.balance >= 0);
      }),
    ),
    { seed: 1337, numRuns: 8 },
  );
}

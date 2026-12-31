const fs = require("node:fs");
const account = { balance: 300 };

function credit(ledger, amount) {
  ledger.balance += amount;
  fs.writeSync(1, `credit ${ledger.balance}\n`);
}

credit(account, 25);
credit(account, 50);

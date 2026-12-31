"""Small HTTP service with one persistent, transactional SQLite session."""

import sqlite3
from http.server import BaseHTTPRequestHandler, HTTPServer

db = sqlite3.connect(":memory:", isolation_level=None)
db.execute("CREATE TABLE accounts(id INTEGER PRIMARY KEY, balance INTEGER)")
db.executemany("INSERT INTO accounts VALUES(?, ?)", [(1, 500), (2, 500)])


class Accounts(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    disable_nagle_algorithm = True

    def log_message(self, *args):
        pass

    def do_POST(self):
        op, _, arg = self.path[1:].partition("/")
        if op == "begin":
            db.execute("BEGIN IMMEDIATE")
        elif op == "commit":
            db.commit()
        elif op in ("transfer", "lose"):
            amount = int(arg)
            db.execute("UPDATE accounts SET balance = balance - ? WHERE id = 1", (amount,))
            # A deliberate one-unit loss exercises detection and shrinking.
            credit = amount - int(op == "lose" and amount > 0)
            db.execute("UPDATE accounts SET balance = balance + ? WHERE id = 2", (credit,))
        elif op != "read":
            self.send_error(400)
            return
        balances = [str(row[0]) for row in db.execute("SELECT balance FROM accounts ORDER BY id")]
        body = ",".join([*balances, str(int(db.in_transaction))]).encode()
        self.send_response(200)
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)


HTTPServer(("0.0.0.0", 8080), Accounts).serve_forever()

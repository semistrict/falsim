// In-memory fixture. Each fork gets its own copy of both the user and session.
import { createServer } from "node:http";

const version = "v1";
let user;
let loggedIn = false;
createServer((req, res) => {
  const url = new URL(req.url, "http://app:8080");
  const name = url.searchParams.get("user");
  if (req.method === "POST" && url.pathname === "/register" && name && !user) {
    user = name;
    res.writeHead(201).end();
  } else if (req.method === "POST" && url.pathname === "/login" && name && name === user) {
    loggedIn = true;
    res.writeHead(200, { "Set-Cookie": "session=fixture; HttpOnly; Path=/" }).end();
  } else if (url.pathname === "/" && loggedIn && req.headers.cookie === "session=fixture") {
    res.writeHead(200, { "Content-Type": "text/plain" }).end(`${user} ${version}`);
  } else {
    res.writeHead(403).end();
  }
}).listen(8080, "0.0.0.0");

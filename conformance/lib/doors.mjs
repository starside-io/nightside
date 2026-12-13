// SPDX-License-Identifier: Apache-2.0 OR MIT
// Test doubles for check 16 (several drops), and nothing else: an HTTP
// proxy that stands in front of one real drop as one of its addresses, and
// a SOCKS5 server that refuses every connection. Neither is part of any
// shipped package.
//
// A door forwards every request to the drop behind it unchanged (the Host
// field included) and logs `{ method, path, status }`. Its mode changes what
// the address does:
//
// - "pass": forwards.
// - "hang": takes the connection and the request, and never answers (a slow
//   address).
// - "tamper": forwards, and in every 200 answer to a message fetch
//   (`GET {addr}/messages/{id}`, whole or one chunk of a part) flips the last
//   byte: the same header, so the same id, with a changed chunk (a lying
//   drop, H39).
// - "cut": forwards the first `allow` chunk uploads (`PUT {addr}/uploads/...`)
//   and closes the connection of every later one without an answer (an
//   interrupted upload).
//
// `down()` stops listening, so the address refuses connections (a dead or
// stopped drop); `up()` listens again on the same port.

import { createServer as createHttpServer, request } from "node:http";
import { createServer as createNetServer } from "node:net";

const FETCH = /^\/v1\/messages\/[a-z2-7]{52}(\/\d+\/\d+)?$/;
const CHUNK_PUT = /^\/v1\/uploads\/[a-z2-7]{52}\/\d+\/\d+$/;

/** Starts a door on 127.0.0.1 in front of the drop on `target` (a port, or null for none). */
export async function startDoor(target = null) {
  const sockets = new Set();
  const door = {
    target,
    mode: "pass",
    allow: 1,
    log: [],
    /** TCP connections accepted, whatever came over them. */
    connections: 0,
    tampered: 0,
    port: 0,
  };
  let puts = 0;
  const server = createHttpServer((req, res) => {
    const path = req.url ?? "";
    const entry = { method: req.method, path, status: 0 };
    door.log.push(entry);
    if (door.mode === "hang") {
      req.resume();
      return;
    }
    if (door.mode === "cut" && req.method === "PUT" && CHUNK_PUT.test(path)) {
      puts++;
      if (puts > door.allow) {
        entry.status = -1;
        req.socket.destroy();
        return;
      }
    }
    if (door.target === null) {
      entry.status = 502;
      req.resume();
      res.writeHead(502, { "Content-Length": 0 }).end();
      return;
    }
    const tamper = door.mode === "tamper" && req.method === "GET" && FETCH.test(path);
    const out = request(
      {
        host: "127.0.0.1",
        port: door.target,
        method: req.method,
        path,
        headers: req.headers,
        agent: false,
      },
      (answer) => {
        entry.status = answer.statusCode;
        if (!tamper || answer.statusCode !== 200) {
          res.writeHead(answer.statusCode, answer.headers);
          answer.pipe(res);
          return;
        }
        const chunks = [];
        answer.on("data", (c) => chunks.push(c));
        answer.on("end", () => {
          const body = Buffer.concat(chunks);
          if (body.length > 0) {
            body[body.length - 1] ^= 0x01;
            door.tampered++;
            entry.tampered = true;
          }
          const headers = { ...answer.headers, "content-length": body.length };
          delete headers["transfer-encoding"];
          res.writeHead(200, headers);
          res.end(body);
        });
      },
    );
    out.on("error", () => {
      entry.status = 502;
      if (!res.headersSent) {
        res.writeHead(502, { "Content-Length": 0 });
      }
      res.end();
    });
    req.pipe(out);
  });
  server.keepAliveTimeout = 1000;
  server.on("connection", (socket) => {
    door.connections++;
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
  });
  const listen = (port) =>
    new Promise((resolve, reject) => {
      server.once("error", reject);
      server.listen(port, "127.0.0.1", () => {
        server.off("error", reject);
        resolve(server.address().port);
      });
    });
  const close = () =>
    new Promise((resolve) => {
      for (const s of sockets) {
        s.destroy();
      }
      if (!server.listening) {
        resolve();
        return;
      }
      server.close(() => resolve());
    });
  door.port = await listen(0);
  door.address = `https://127.0.0.1:${door.port}/v1`;
  door.down = close;
  door.up = async () => {
    if (!server.listening) {
      await listen(door.port);
    }
  };
  door.stop = close;
  /** Log entries since `mark`, a length of `log` taken before. */
  door.since = (mark) => door.log.slice(mark);
  door.reset = (mode = "pass") => {
    door.mode = mode;
    puts = 0;
  };
  return door;
}

/**
 * A SOCKS5 server on 127.0.0.1 that accepts the greeting (with or without
 * a username and password), logs the host of each CONNECT and answers
 * "host unreachable" (X'04'). Nothing is ever connected.
 */
export async function startRefusingSocks() {
  const socks = { hosts: [], port: 0 };
  const sockets = new Set();
  const server = createNetServer((socket) => {
    sockets.add(socket);
    socket.on("close", () => sockets.delete(socket));
    socket.on("error", () => {});
    let buffer = Buffer.alloc(0);
    let stage = "greeting";
    socket.on("data", (data) => {
      buffer = Buffer.concat([buffer, data]);
      for (;;) {
        if (stage === "greeting") {
          if (buffer.length < 2 || buffer.length < 2 + buffer[1]) {
            return;
          }
          const methods = [...buffer.subarray(2, 2 + buffer[1])];
          buffer = buffer.subarray(2 + buffer[1]);
          const auth = methods.includes(2);
          socket.write(Buffer.from([5, auth ? 2 : 0]));
          stage = auth ? "auth" : "request";
        } else if (stage === "auth") {
          if (buffer.length < 2) {
            return;
          }
          const ulen = buffer[1];
          if (buffer.length < 3 + ulen || buffer.length < 3 + ulen + buffer[2 + ulen]) {
            return;
          }
          buffer = buffer.subarray(3 + ulen + buffer[2 + ulen]);
          socket.write(Buffer.from([1, 0]));
          stage = "request";
        } else {
          if (buffer.length < 5) {
            return;
          }
          const type = buffer[3];
          let host;
          let end;
          if (type === 3) {
            end = 5 + buffer[4] + 2;
            if (buffer.length < end) {
              return;
            }
            host = buffer.subarray(5, 5 + buffer[4]).toString("latin1");
          } else {
            end = type === 1 ? 4 + 4 + 2 : 4 + 16 + 2;
            if (buffer.length < end) {
              return;
            }
            host = type === 1 ? [...buffer.subarray(4, 8)].join(".") : "ipv6";
          }
          socks.hosts.push(host);
          socket.end(Buffer.from([5, 4, 0, 1, 0, 0, 0, 0, 0, 0]));
          return;
        }
      }
    });
  });
  await new Promise((resolve) => server.listen(0, "127.0.0.1", resolve));
  socks.port = server.address().port;
  socks.stop = () =>
    new Promise((resolve) => {
      for (const s of sockets) {
        s.destroy();
      }
      server.close(() => resolve());
    });
  return socks;
}

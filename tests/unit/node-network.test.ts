// Exercises the real Node transport against a LOOPBACK test server only (no external network).
// The transport itself performs no SSRF validation; that is the analyzer's job (see redirect-analyzer tests).
import http from "node:http";
import type { AddressInfo } from "node:net";
import { afterAll, beforeAll, describe, expect, it } from "vitest";
import { nodeDnsResolver, nodeHopTransport } from "../../src/security/node-network.js";

interface Seen {
  method: string | undefined;
  host: string | undefined;
  path: string | undefined;
}

let server: http.Server;
let port = 0;
const seen: Seen[] = [];

beforeAll(async () => {
  server = http.createServer((req, res) => {
    seen.push({ method: req.method, host: req.headers.host, path: req.url });
    if (req.url === "/redirect") {
      res.writeHead(302, { Location: "/next" });
      res.end();
    } else if (req.url === "/bigbody") {
      // Headers are sent, then the body never finishes: a transport that reads the body would hang.
      res.writeHead(200, { "Content-Type": "text/html" });
      res.write("<html>".repeat(1000));
    } else if (req.url === "/silent") {
      // never respond
    } else {
      res.writeHead(200);
      res.end("ok");
    }
  });
  await new Promise<void>((resolve) => server.listen(0, "127.0.0.1", resolve));
  port = (server.address() as AddressInfo).port;
});

afterAll(async () => {
  server.closeAllConnections();
  await new Promise<void>((resolve) => server.close(() => resolve()));
});

const req = (path: string, extra: Partial<Parameters<typeof nodeHopTransport>[0]> = {}) => ({
  url: `http://school.example.com:${port}${path}`,
  hostname: "school.example.com",
  address: "127.0.0.1", // pinned: the fake hostname is never resolved
  family: 4 as const,
  method: "HEAD" as const,
  timeoutMs: 2000,
  signal: new AbortController().signal,
  ...extra,
});

describe("nodeHopTransport (loopback only)", () => {
  it("connects to the pinned address (not DNS) and keeps the original Host header", async () => {
    seen.length = 0;
    const r = await nodeHopTransport(req("/plain"));
    expect(r).toEqual({ status: 200, location: null });
    expect(seen[0]).toMatchObject({ method: "HEAD", host: `school.example.com:${port}`, path: "/plain" });
  });

  it("returns status and Location of a redirect without following it", async () => {
    seen.length = 0;
    const r = await nodeHopTransport(req("/redirect"));
    expect(r).toEqual({ status: 302, location: "/next" });
    expect(seen.map((s) => s.path)).toEqual(["/redirect"]);
  });

  it("resolves on headers alone and does not wait for the body", async () => {
    const r = await nodeHopTransport(req("/bigbody", { method: "GET" }));
    expect(r.status).toBe(200);
  });

  it("rejects when the server never answers (timeout)", async () => {
    await expect(nodeHopTransport(req("/silent", { timeoutMs: 100 }))).rejects.toBeInstanceOf(Error);
  });

  it("rejects when the signal is aborted", async () => {
    const controller = new AbortController();
    const pending = nodeHopTransport(req("/silent", { signal: controller.signal }));
    controller.abort();
    await expect(pending).rejects.toBeInstanceOf(Error);
  });
});

describe("nodeDnsResolver", () => {
  it("resolves the loopback name 'localhost' to addresses (local lookup only)", async () => {
    const addrs = await nodeDnsResolver("localhost");
    expect(addrs.length).toBeGreaterThan(0);
    for (const a of addrs) expect([4, 6]).toContain(a.family);
  });
});

// Real DNS resolver and HTTP transport for the redirect analyzer (Node built-ins only).
//
// Security properties:
//  - the transport connects to the address the analyzer already validated; it never resolves the
//    hostname itself, so DNS rebinding between "check" and "connect" is not possible
//  - HTTP Host header and TLS SNI/certificate name still use the original hostname
//  - only response headers are used: the response is destroyed immediately, the body is never read
//  - no automatic redirect following, no cookies, no JavaScript, no downloads
import { lookup } from "node:dns/promises";
import http from "node:http";
import https from "node:https";
import type { DnsResolver, HopRequest, HopResponse, HopTransport } from "./redirect-analyzer.js";

export const nodeDnsResolver: DnsResolver = async (hostname) => {
  const records = await lookup(hostname, { all: true, verbatim: true });
  return records.map((r) => ({ address: r.address, family: r.family === 6 ? 6 : 4 }));
};

const USER_AGENT = "school-security-bot-link-check/0.1";

export const nodeHopTransport: HopTransport = (req: HopRequest): Promise<HopResponse> =>
  new Promise<HopResponse>((resolve, reject) => {
    let target: URL;
    try {
      target = new URL(req.url);
    } catch (err) {
      reject(err);
      return;
    }
    const secure = target.protocol === "https:";
    if (!secure && target.protocol !== "http:") {
      reject(new Error("unsupported protocol"));
      return;
    }
    const isIpLiteral = req.address === req.hostname || `[${req.address}]` === req.hostname;

    const options: https.RequestOptions = {
      method: req.method,
      host: req.address, // pinned, already validated; Node does not resolve an IP literal
      port: target.port !== "" ? Number(target.port) : secure ? 443 : 80,
      path: `${target.pathname}${target.search}`,
      headers: {
        Host: target.host,
        "User-Agent": USER_AGENT,
        Accept: "*/*",
        Connection: "close",
      },
      agent: false,
      timeout: req.timeoutMs,
      signal: req.signal,
      ...(secure && !isIpLiteral ? { servername: target.hostname } : {}),
    };

    const clientRequest = (secure ? https : http).request(options, (res) => {
      const location = res.headers.location;
      const response: HopResponse = {
        status: res.statusCode ?? 0,
        location: typeof location === "string" ? location : null,
      };
      // Headers are all we need: drop the body without reading it.
      res.destroy();
      clientRequest.destroy();
      resolve(response);
    });
    clientRequest.on("timeout", () => {
      clientRequest.destroy(new Error("request timeout"));
    });
    clientRequest.on("error", (err) => reject(err));
    clientRequest.end();
  });

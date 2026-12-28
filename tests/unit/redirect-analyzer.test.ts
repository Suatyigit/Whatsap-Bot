import { describe, expect, it } from "vitest";
import {
  RedirectAnalyzer,
  type DnsResolver,
  type HopRequest,
  type HopResponse,
  type HopTransport,
} from "../../src/security/redirect-analyzer.js";

// All hostnames/addresses below are fake or documentation-style; nothing here touches the network.
const PUBLIC_V4 = "93.184.216.34";
const PUBLIC_V6 = "2606:4700:4700::1111";

type Table = Record<string, HopResponse | ((req: HopRequest) => HopResponse)>;

function setup(table: Table, opts: { dns?: DnsResolver; maxHops?: number; hopTimeoutMs?: number } = {}) {
  const requests: HopRequest[] = [];
  const transport: HopTransport = async (req) => {
    requests.push(req);
    const entry = table[req.url];
    if (entry === undefined) throw new Error("unexpected request");
    return typeof entry === "function" ? entry(req) : entry;
  };
  const dnsCalls: string[] = [];
  const resolveDns: DnsResolver =
    opts.dns ??
    (async (hostname) => {
      dnsCalls.push(hostname);
      return [{ address: PUBLIC_V4, family: 4 }];
    });
  const analyzer = new RedirectAnalyzer({
    resolveDns,
    transport,
    maxHops: opts.maxHops ?? 5,
    ...(opts.hopTimeoutMs !== undefined ? { hopTimeoutMs: opts.hopTimeoutMs } : {}),
  });
  return { analyzer, requests, dnsCalls };
}

const ok = (): HopResponse => ({ status: 200, location: null });
const redirect = (location: string, status = 302): HopResponse => ({ status, location });

describe("RedirectAnalyzer", () => {
  it("URL that does not redirect resolves as final with 0 redirects", async () => {
    const { analyzer, requests } = setup({ "https://a.example.com/x": ok() });
    const r = await analyzer.analyze("https://a.example.com/x");
    expect(r).toMatchObject({ status: "final", redirectCount: 0, finalHostname: "a.example.com", finalStatusCode: 200 });
    expect(r.chainUrls).toEqual(["https://a.example.com/x"]);
    expect(requests).toHaveLength(1);
    expect(requests[0]).toMatchObject({ method: "HEAD", address: PUBLIC_V4, hostname: "a.example.com" });
  });

  it("follows a chain including relative Location and detects a cross-domain destination", async () => {
    const { analyzer } = setup({
      "https://short.example.com/abc": redirect("https://mid.example.org/step", 301),
      "https://mid.example.org/step": redirect("/landing", 307),
      "https://mid.example.org/landing": ok(),
    });
    const r = await analyzer.analyze("https://short.example.com/abc");
    expect(r.status).toBe("final");
    expect(r.redirectCount).toBe(2);
    expect(r.chainHostnames).toEqual(["short.example.com", "mid.example.org", "mid.example.org"]);
    expect(r.finalUrl).toBe("https://mid.example.org/landing");
    expect(r.crossDomain).toBe(true);
  });

  it("enforces the hop limit", async () => {
    const { analyzer, requests } = setup(
      {
        "https://a.example.com/1": redirect("https://a.example.com/2"),
        "https://a.example.com/2": redirect("https://a.example.com/3"),
        "https://a.example.com/3": redirect("https://a.example.com/4"),
        "https://a.example.com/4": ok(),
      },
      { maxHops: 2 },
    );
    const r = await analyzer.analyze("https://a.example.com/1");
    expect(r.status).toBe("too_many_hops");
    expect(r.finalUrl).toBeNull();
    expect(requests).toHaveLength(3);
  });

  it("maxHops = 0 refuses any redirect", async () => {
    const { analyzer } = setup({ "https://a.example.com/1": redirect("https://a.example.com/2") }, { maxHops: 0 });
    expect((await analyzer.analyze("https://a.example.com/1")).status).toBe("too_many_hops");
  });

  it("detects a redirect loop", async () => {
    const { analyzer, requests } = setup({
      "https://a.example.com/1": redirect("https://a.example.com/2"),
      "https://a.example.com/2": redirect("https://a.example.com/1"),
    });
    const r = await analyzer.analyze("https://a.example.com/1");
    expect(r.status).toBe("redirect_loop");
    expect(requests).toHaveLength(2);
  });

  it.each(["javascript:alert(1)", "ftp://files.example.com/x", "data:text/html,hi", "file:///etc/passwd"])(
    "refuses redirect to unsafe protocol %s",
    async (location) => {
      const { analyzer, requests } = setup({ "https://a.example.com/1": redirect(location) });
      const r = await analyzer.analyze("https://a.example.com/1");
      expect(r.status).toBe("unsafe_protocol");
      expect(requests).toHaveLength(1);
    },
  );

  it.each([
    "http://127.0.0.1/admin",
    "http://localhost/admin",
    "http://169.254.169.254/latest/meta-data/",
    "http://10.0.0.5/",
    "http://[::1]/",
    "http://2130706433/", // decimal form of 127.0.0.1, normalized by the URL parser
    "http://intranet/",
  ])("never contacts internal redirect target %s", async (target) => {
    const { analyzer, requests, dnsCalls } = setup({ "https://a.example.com/1": redirect(target) });
    const r = await analyzer.analyze("https://a.example.com/1");
    expect(r.status).toBe("unsafe_destination");
    expect(requests).toHaveLength(1); // only the first, public hop was requested
    expect(dnsCalls).toEqual(["a.example.com"]); // internal/IP targets are not even resolved
  });

  it("refuses a hostname that resolves to a private address", async () => {
    const { analyzer, requests } = setup(
      { "https://a.example.com/1": ok() },
      { dns: async () => [{ address: "10.1.2.3", family: 4 }] },
    );
    const r = await analyzer.analyze("https://a.example.com/1");
    expect(r).toMatchObject({ status: "unsafe_destination", reason: "resolved_to_private_or_reserved_ip" });
    expect(requests).toHaveLength(0);
  });

  it("refuses mixed public+private DNS answers", async () => {
    const { analyzer, requests } = setup(
      { "https://a.example.com/1": ok() },
      {
        dns: async () => [
          { address: PUBLIC_V4, family: 4 },
          { address: "192.168.1.10", family: 4 },
        ],
      },
    );
    expect((await analyzer.analyze("https://a.example.com/1")).status).toBe("unsafe_destination");
    expect(requests).toHaveLength(0);
  });

  it("refuses private IPv6 and IPv4-mapped private answers", async () => {
    for (const bad of ["fd00::1", "::ffff:127.0.0.1", "fe80::1"]) {
      const { analyzer, requests } = setup(
        { "https://a.example.com/1": ok() },
        { dns: async () => [{ address: bad, family: 6 }] },
      );
      expect((await analyzer.analyze("https://a.example.com/1")).status).toBe("unsafe_destination");
      expect(requests).toHaveLength(0);
    }
  });

  it("DNS rebinding: the transport is pinned to the validated address and DNS is queried once per hop", async () => {
    let calls = 0;
    const { analyzer, requests } = setup(
      { "https://a.example.com/1": ok() },
      {
        // A rebinding server answers public first, private afterwards. A second lookup would be exploitable.
        dns: async () => {
          calls += 1;
          return [{ address: calls === 1 ? PUBLIC_V4 : "127.0.0.1", family: 4 }];
        },
      },
    );
    const r = await analyzer.analyze("https://a.example.com/1");
    expect(r.status).toBe("final");
    expect(calls).toBe(1);
    expect(requests[0]?.address).toBe(PUBLIC_V4);
  });

  it("passes an IPv6 family through to the transport", async () => {
    const { analyzer, requests } = setup(
      { "https://a.example.com/1": ok() },
      { dns: async () => [{ address: PUBLIC_V6, family: 6 }] },
    );
    await analyzer.analyze("https://a.example.com/1");
    expect(requests[0]).toMatchObject({ address: PUBLIC_V6, family: 6 });
  });

  it("a public IP literal needs no DNS and is pinned to itself", async () => {
    const { analyzer, requests, dnsCalls } = setup({ "http://93.184.216.34/x": ok() });
    const r = await analyzer.analyze("http://93.184.216.34/x");
    expect(r.status).toBe("final");
    expect(dnsCalls).toHaveLength(0);
    expect(requests[0]?.address).toBe(PUBLIC_V4);
  });

  it("DNS failure and empty answers are dns_error (never safe, never contacted)", async () => {
    const failing = setup({}, { dns: async () => { throw new Error("ENOTFOUND"); } });
    expect((await failing.analyzer.analyze("https://a.example.com/1")).status).toBe("dns_error");
    const empty = setup({}, { dns: async () => [] });
    expect((await empty.analyzer.analyze("https://a.example.com/1")).status).toBe("dns_error");
    expect(failing.requests).toHaveLength(0);
    expect(empty.requests).toHaveLength(0);
  });

  it("a hanging DNS lookup times out", async () => {
    const { analyzer } = setup({}, { dns: () => new Promise(() => undefined), hopTimeoutMs: 20 });
    expect((await analyzer.analyze("https://a.example.com/1")).status).toBe("timeout");
  });

  it("a hanging transport times out and aborts the request", async () => {
    let signal: AbortSignal | undefined;
    const { analyzer } = setup(
      {
        "https://a.example.com/1": (req) => {
          signal = req.signal;
          return new Promise<HopResponse>(() => undefined) as unknown as HopResponse;
        },
      },
      { hopTimeoutMs: 20 },
    );
    const r = await analyzer.analyze("https://a.example.com/1");
    expect(r.status).toBe("timeout");
    expect(signal?.aborted).toBe(true);
  });

  it("a transport error is network_error", async () => {
    const { analyzer } = setup({}); // unexpected request -> transport throws
    expect((await analyzer.analyze("https://a.example.com/1")).status).toBe("network_error");
  });

  it("refuses unusual ports and userinfo before connecting", async () => {
    const port = setup({});
    expect(await port.analyzer.analyze("http://a.example.com:8080/x")).toMatchObject({
      status: "unsafe_destination",
      reason: "unusual_port",
    });
    const userinfo = setup({});
    expect(await userinfo.analyzer.analyze("http://user:pw@a.example.com/x")).toMatchObject({
      status: "unsafe_destination",
      reason: "userinfo_in_url",
    });
    expect(port.requests).toHaveLength(0);
    expect(userinfo.requests).toHaveLength(0);
  });

  it("retries with GET (headers only) when HEAD is rejected", async () => {
    const { analyzer, requests } = setup({
      "https://a.example.com/1": (req) => (req.method === "HEAD" ? { status: 405, location: null } : redirect("https://b.example.org/2")),
      "https://b.example.org/2": ok(),
    });
    const r = await analyzer.analyze("https://a.example.com/1");
    expect(r.status).toBe("final");
    expect(requests.map((q) => q.method)).toEqual(["HEAD", "GET", "HEAD"]);
  });

  it("a redirect without Location is malformed_redirect", async () => {
    const { analyzer } = setup({ "https://a.example.com/1": { status: 302, location: null } });
    expect((await analyzer.analyze("https://a.example.com/1")).status).toBe("malformed_redirect");
  });

  it("malformed input URL is malformed_url and nothing is requested", async () => {
    const { analyzer, requests } = setup({});
    expect((await analyzer.analyze("javascript:alert(1)")).status).toBe("malformed_url");
    expect(requests).toHaveLength(0);
  });

  it("HTTP error statuses at the destination still count as a resolved (final) chain", async () => {
    const { analyzer } = setup({ "https://a.example.com/1": { status: 404, location: null } });
    expect(await analyzer.analyze("https://a.example.com/1")).toMatchObject({ status: "final", finalStatusCode: 404 });
  });
});

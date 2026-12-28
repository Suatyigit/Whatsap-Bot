// Local-only management panel (http://127.0.0.1:<port>).
//
// Security boundaries:
//  - Binds exclusively to 127.0.0.1 (never reachable over LAN/WAN).
//  - Rejects non-loopback Host headers (DNS-rebinding defense) and cross-origin Origin headers.
//  - Protects state-changing POST endpoints with a per-process cryptographic X-Panel-Token (CSRF defense).
//  - Never exposes API keys, session secrets, raw QR payloads, or unmasked phone numbers.
import { randomBytes, timingSafeEqual } from "node:crypto";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { z } from "zod";
import type { WipeUserDataReport } from "../database/repositories/index.js";
import type { Logger } from "../utils/logger.js";
import type { AdapterSessionStatus, SessionResetResult } from "../whatsapp/wwebjs-adapter.js";

export const PANEL_HOST = "127.0.0.1";
const MAX_BODY_BYTES = 4096;

export interface PanelStats {
  groups: number;
  securityEvents: number;
  trustedDomains: number;
  memberAllowedDomains: number;
}

export interface WipeRequestOptions {
  clearDatabase: boolean;
  clearDomainLists: boolean;
}

export interface WipeOutcome {
  sessionReset: SessionResetResult;
  databaseReport?: WipeUserDataReport;
}

export interface ControlPanelDeps {
  port: number;
  getSessionStatus: () => AdapterSessionStatus;
  getStats: () => PanelStats;
  onWipeUserData: (options: WipeRequestOptions) => Promise<WipeOutcome>;
  onClearEvents: () => Promise<{ eventsRemoved: number; cacheRemoved: number }>;
  logger?: Logger;
  /** Optional fixed token for deterministic unit tests; defaults to 24 random bytes (hex). */
  token?: string;
}

export interface RunningControlPanel {
  readonly host: string;
  readonly port: number;
  readonly url: string;
  stop(): Promise<void>;
}

const WipeBodySchema = z.object({
  clearDatabase: z.boolean().default(true),
  clearDomainLists: z.boolean().default(false),
});

function hasValidToken(provided: string | undefined, expected: string): boolean {
  if (!provided) return false;
  const a = Buffer.from(provided, "utf8");
  const b = Buffer.from(expected, "utf8");
  return a.length === b.length && timingSafeEqual(a, b);
}

function isLoopbackHostHeader(hostHeader: string | undefined, port: number): boolean {
  if (!hostHeader) return false;
  const h = hostHeader.trim().toLowerCase();
  return h === `127.0.0.1:${port}` || h === `localhost:${port}` || h === "127.0.0.1" || h === "localhost";
}

function isAllowedOriginHeader(originHeader: string | undefined, port: number): boolean {
  if (originHeader === undefined) return true;
  const o = originHeader.trim().toLowerCase();
  return o === `http://127.0.0.1:${port}` || o === `http://localhost:${port}`;
}

function setSecurityHeaders(res: ServerResponse): void {
  res.setHeader("Cache-Control", "no-store");
  res.setHeader("X-Content-Type-Options", "nosniff");
  res.setHeader("X-Frame-Options", "DENY");
  res.setHeader(
    "Content-Security-Policy",
    "default-src 'none'; style-src 'unsafe-inline'; script-src 'unsafe-inline'; connect-src 'self'",
  );
}

function sendJson(res: ServerResponse, statusCode: number, body: unknown): void {
  setSecurityHeaders(res);
  res.statusCode = statusCode;
  res.setHeader("Content-Type", "application/json; charset=utf-8");
  res.end(JSON.stringify(body));
}

async function readJsonBody(req: IncomingMessage): Promise<{ ok: true; data: unknown } | { ok: false; status: number; error: string }> {
  const chunks: Buffer[] = [];
  let total = 0;
  for await (const chunk of req) {
    const buf = Buffer.isBuffer(chunk) ? chunk : Buffer.from(String(chunk));
    total += buf.length;
    if (total > MAX_BODY_BYTES) {
      return { ok: false, status: 413, error: "Request body too large" };
    }
    chunks.push(buf);
  }
  const raw = Buffer.concat(chunks).toString("utf8").trim();
  if (raw === "") return { ok: true, data: {} };
  try {
    return { ok: true, data: JSON.parse(raw) as unknown };
  } catch {
    return { ok: false, status: 400, error: "Invalid JSON payload" };
  }
}

function renderPanelHtml(token: string): string {
  return `<!DOCTYPE html>
<html lang="tr">
<head>
  <meta charset="utf-8" />
  <meta name="viewport" content="width=device-width, initial-scale=1" />
  <title>WhatsApp Güvenlik Botu — Yerel Kontrol Paneli</title>
  <style>
    :root {
      --bg: #0f172a;
      --card: #1e293b;
      --border: #334155;
      --text: #f1f5f9;
      --muted: #94a3b8;
      --ok: #22c55e;
      --warn: #f59e0b;
      --danger: #ef4444;
      --danger-hover: #dc2626;
      --secondary: #334155;
    }
    * { box-sizing: border-box; }
    body {
      margin: 0;
      min-height: 100vh;
      font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
      background: var(--bg);
      color: var(--text);
      display: flex;
      align-items: center;
      justify-content: center;
      padding: 20px;
    }
    .panel {
      width: 100%;
      max-width: 520px;
      background: var(--card);
      border: 1px solid var(--border);
      border-radius: 14px;
      padding: 22px;
      box-shadow: 0 18px 40px rgba(0, 0, 0, 0.35);
    }
    .header {
      display: flex;
      align-items: center;
      justify-content: space-between;
      gap: 12px;
      margin-bottom: 16px;
      padding-bottom: 14px;
      border-bottom: 1px solid var(--border);
    }
    .title { font-size: 17px; font-weight: 700; margin: 0; }
    .local-tag {
      font-size: 11px;
      color: var(--muted);
      background: rgba(148, 163, 184, 0.12);
      border: 1px solid var(--border);
      padding: 3px 8px;
      border-radius: 999px;
      white-space: nowrap;
    }
    .status-box {
      background: rgba(15, 23, 42, 0.6);
      border: 1px solid var(--border);
      border-radius: 10px;
      padding: 14px;
      margin-bottom: 16px;
    }
    .status-row {
      display: flex;
      align-items: center;
      justify-content: space-between;
      margin-bottom: 8px;
      font-size: 13.5px;
    }
    .status-row:last-child { margin-bottom: 0; }
    .label { color: var(--muted); }
    .badge {
      display: inline-flex;
      align-items: center;
      gap: 6px;
      font-weight: 600;
      font-size: 12.5px;
      padding: 3px 10px;
      border-radius: 999px;
    }
    .badge-ok { background: rgba(34, 197, 94, 0.15); color: #4ade80; }
    .badge-warn { background: rgba(245, 158, 11, 0.15); color: #fbbf24; }
    .badge-off { background: rgba(239, 68, 68, 0.15); color: #f87171; }
    .hint {
      font-size: 12.5px;
      color: var(--muted);
      line-height: 1.5;
      margin: 0 0 14px 0;
    }
    .options {
      display: flex;
      flex-direction: column;
      gap: 8px;
      margin-bottom: 16px;
      font-size: 13px;
      color: #cbd5e1;
    }
    .options label {
      display: flex;
      align-items: center;
      gap: 8px;
      cursor: pointer;
    }
    .btn {
      width: 100%;
      border: none;
      border-radius: 9px;
      padding: 11px 14px;
      font-size: 14px;
      font-weight: 600;
      cursor: pointer;
      transition: background 0.15s, opacity 0.15s;
    }
    .btn:disabled { opacity: 0.55; cursor: not-allowed; }
    .btn-danger { background: var(--danger); color: #fff; }
    .btn-danger:hover:not(:disabled) { background: var(--danger-hover); }
    .btn-secondary {
      margin-top: 9px;
      background: var(--secondary);
      color: var(--text);
      font-size: 12.5px;
      padding: 9px 12px;
    }
    .btn-secondary:hover:not(:disabled) { background: #475569; }
    .confirm-box {
      display: none;
      margin-top: 10px;
      padding: 12px;
      border-radius: 10px;
      border: 1px solid rgba(239, 68, 68, 0.45);
      background: rgba(239, 68, 68, 0.1);
    }
    .confirm-box.visible { display: block; }
    .confirm-text { font-size: 12.5px; margin: 0 0 10px 0; color: #fecaca; line-height: 1.45; }
    .confirm-actions { display: flex; gap: 8px; }
    .msg {
      display: none;
      margin-top: 12px;
      padding: 10px 12px;
      border-radius: 8px;
      font-size: 12.5px;
      line-height: 1.45;
    }
    .msg.ok { display: block; background: rgba(34, 197, 94, 0.14); border: 1px solid rgba(34, 197, 94, 0.35); color: #86efac; }
    .msg.err { display: block; background: rgba(239, 68, 68, 0.14); border: 1px solid rgba(239, 68, 68, 0.35); color: #fca5a5; }
  </style>
</head>
<body>
  <main class="panel">
    <div class="header">
      <h1 class="title">WhatsApp Güvenlik Botu</h1>
      <span class="local-tag">Yerel Panel (127.0.0.1)</span>
    </div>

    <section class="status-box" aria-label="Durum Özeti">
      <div class="status-row">
        <span class="label">Bağlantı Durumu</span>
        <span id="stateBadge" class="badge badge-warn">Yükleniyor...</span>
      </div>
      <div class="status-row">
        <span class="label">Kayıtlı Hesap</span>
        <span id="accountVal">—</span>
      </div>
      <div class="status-row">
        <span class="label">Oturum Dosyası</span>
        <span id="sessionVal">—</span>
      </div>
      <div class="status-row">
        <span class="label">Korunan Grup / Olay Kaydı</span>
        <span id="statsVal">0 / 0</span>
      </div>
    </section>

    <p class="hint" id="qrHint">
      İlk kurulumda veya oturum sıfırlandığında <strong>terminal ekranında QR kodu</strong> gösterilir.
      WhatsApp &gt; Bağlı Cihazlar &gt; Cihaz Bağla adımından okutabilirsiniz.
    </p>

    <div class="options">
      <label>
        <input type="checkbox" id="chkDb" checked />
        <span>Veritabanındaki kullanıcı, grup ve olay geçmişini de sil</span>
      </label>
      <label>
        <input type="checkbox" id="chkDomains" />
        <span>İzin verilen alan adı listelerini de sıfırla</span>
      </label>
    </div>

    <button type="button" id="wipeBtn" class="btn btn-danger">
      Kayıtlı Kişinin Verilerini Sil ve Yeni QR Oluştur
    </button>

    <div id="confirmBox" class="confirm-box">
      <p class="confirm-text">
        Kayıtlı WhatsApp oturumu kapatılacak, yerel oturum dosyaları ve seçili kullanıcı verileri kalıcı olarak silinecek, ardından terminalde yeni QR kodu üretilecektir. Onaylıyor musunuz?
      </p>
      <div class="confirm-actions">
        <button type="button" id="confirmYes" class="btn btn-danger">Evet, Verileri Sil</button>
        <button type="button" id="confirmNo" class="btn btn-secondary" style="margin-top:0">Vazgeç</button>
      </div>
    </div>

    <button type="button" id="clearEventsBtn" class="btn btn-secondary">
      Oturumu Kapatmadan Yalnızca Olay Geçmişini Temizle
    </button>

    <div id="feedback" class="msg" role="status"></div>
  </main>

  <script>
    const TOKEN = ${JSON.stringify(token)};
    const stateBadge = document.getElementById("stateBadge");
    const accountVal = document.getElementById("accountVal");
    const sessionVal = document.getElementById("sessionVal");
    const statsVal = document.getElementById("statsVal");
    const wipeBtn = document.getElementById("wipeBtn");
    const confirmBox = document.getElementById("confirmBox");
    const confirmYes = document.getElementById("confirmYes");
    const confirmNo = document.getElementById("confirmNo");
    const clearEventsBtn = document.getElementById("clearEventsBtn");
    const chkDb = document.getElementById("chkDb");
    const chkDomains = document.getElementById("chkDomains");
    const feedback = document.getElementById("feedback");

    const STATE_MAP = {
      ready: ["Bağlı ve Aktif", "badge-ok"],
      authenticated: ["Doğrulandı (Hazırlanıyor)", "badge-ok"],
      qr_pending: ["QR Bekleniyor (Terminalden Okutun)", "badge-warn"],
      starting: ["Başlatılıyor...", "badge-warn"],
      resetting: ["Veriler Siliniyor...", "badge-warn"],
      disconnected: ["Bağlantı Kesildi", "badge-off"],
      reconnecting: ["Yeniden Bağlanıyor...", "badge-warn"],
      auth_failure: ["Kimlik Doğrulama Hatası", "badge-off"],
      stopped: ["Durduruldu", "badge-off"]
    };

    function showMsg(kind, text) {
      feedback.className = "msg " + kind;
      feedback.textContent = text;
    }

    function applyStatus(data) {
      if (!data || !data.session) return;
      const info = STATE_MAP[data.session.state] || [data.session.state, "badge-warn"];
      stateBadge.textContent = info[0];
      stateBadge.className = "badge " + info[1];
      accountVal.textContent = data.session.linkedAccountMasked || (data.session.state === "ready" ? "Aktif Oturum" : "Kayıtlı hesap yok");
      sessionVal.textContent =
        data.session.state === "qr_pending"
          ? "Temiz (Yeni QR Bekleniyor)"
          : data.session.hasSavedSessionFiles
            ? "Mevcut"
            : "Temiz";
      if (data.stats) {
        statsVal.textContent = data.stats.groups + " grup / " + data.stats.securityEvents + " olay";
      }
    }

    async function refreshStatus() {
      try {
        const r = await fetch("/api/status", { cache: "no-store" });
        if (r.ok) applyStatus(await r.json());
      } catch {}
    }

    wipeBtn.addEventListener("click", () => {
      confirmBox.classList.add("visible");
    });

    confirmNo.addEventListener("click", () => {
      confirmBox.classList.remove("visible");
    });

    confirmYes.addEventListener("click", async () => {
      confirmBox.classList.remove("visible");
      wipeBtn.disabled = true;
      clearEventsBtn.disabled = true;
      showMsg("ok", "Kayıtlı kişi verileri siliniyor ve yeni QR hazırlanıyor...");
      try {
        const r = await fetch("/api/wipe-user-data", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Panel-Token": TOKEN },
          body: JSON.stringify({
            clearDatabase: chkDb.checked,
            clearDomainLists: chkDomains.checked
          })
        });
        const body = await r.json();
        if (!r.ok) throw new Error(body.error || "İşlem başarısız oldu");
        applyStatus(body);
        showMsg("ok", body.message || "Kayıtlı kişinin verileri silindi. Terminal ekranında yeni QR kodu oluşturuluyor.");
      } catch (e) {
        showMsg("err", "Hata: " + (e && e.message ? e.message : String(e)));
      } finally {
        wipeBtn.disabled = false;
        clearEventsBtn.disabled = false;
        void refreshStatus();
      }
    });

    clearEventsBtn.addEventListener("click", async () => {
      clearEventsBtn.disabled = true;
      try {
        const r = await fetch("/api/clear-events", {
          method: "POST",
          headers: { "Content-Type": "application/json", "X-Panel-Token": TOKEN },
          body: "{}"
        });
        const body = await r.json();
        if (!r.ok) throw new Error(body.error || "Temizleme başarısız oldu");
        showMsg("ok", "Olay geçmişi temizlendi (" + body.eventsRemoved + " kayıt silindi).");
      } catch (e) {
        showMsg("err", "Hata: " + (e && e.message ? e.message : String(e)));
      } finally {
        clearEventsBtn.disabled = false;
        void refreshStatus();
      }
    });

    void refreshStatus();
    setInterval(refreshStatus, 2000);
  </script>
</body>
</html>`;
}

function listenLoopback(server: Server, port: number): Promise<number> {
  return new Promise<number>((resolvePort, reject) => {
    const onError = (err: NodeJS.ErrnoException) => {
      server.removeListener("listening", onListening);
      reject(err);
    };
    const onListening = () => {
      server.removeListener("error", onError);
      const addr = server.address() as AddressInfo | null;
      resolvePort(addr ? addr.port : port);
    };
    server.once("error", onError);
    server.once("listening", onListening);
    server.listen(port, PANEL_HOST);
  });
}

export async function startControlPanel(deps: ControlPanelDeps): Promise<RunningControlPanel> {
  const token = deps.token ?? randomBytes(24).toString("hex");
  const html = renderPanelHtml(token);
  let boundPort = deps.port;

  const server = createServer(async (req, res) => {
    try {
      if (!isLoopbackHostHeader(req.headers.host, boundPort)) {
        sendJson(res, 403, { ok: false, error: "Forbidden host" });
        return;
      }

      const method = req.method ?? "GET";
      const path = (req.url ?? "/").split("?")[0] ?? "/";

      if (method === "GET" && path === "/") {
        setSecurityHeaders(res);
        res.statusCode = 200;
        res.setHeader("Content-Type", "text/html; charset=utf-8");
        res.end(html);
        return;
      }

      if (method === "GET" && path === "/api/status") {
        sendJson(res, 200, {
          ok: true,
          session: deps.getSessionStatus(),
          stats: deps.getStats(),
        });
        return;
      }

      if (method === "POST" && (path === "/api/wipe-user-data" || path === "/api/clear-events")) {
        if (!isAllowedOriginHeader(req.headers.origin, boundPort)) {
          sendJson(res, 403, { ok: false, error: "Forbidden origin" });
          return;
        }
        const headerToken = typeof req.headers["x-panel-token"] === "string" ? req.headers["x-panel-token"] : undefined;
        if (!hasValidToken(headerToken, token)) {
          sendJson(res, 403, { ok: false, error: "Invalid panel security token" });
          return;
        }

        const body = await readJsonBody(req);
        if (!body.ok) {
          sendJson(res, body.status, { ok: false, error: body.error });
          return;
        }

        if (path === "/api/clear-events") {
          const cleared = await deps.onClearEvents();
          deps.logger?.info("security event history cleared via local panel", cleared);
          sendJson(res, 200, {
            ok: true,
            eventsRemoved: cleared.eventsRemoved,
            session: deps.getSessionStatus(),
            stats: deps.getStats(),
          });
          return;
        }

        const parsed = WipeBodySchema.safeParse(body.data);
        if (!parsed.success) {
          sendJson(res, 400, { ok: false, error: "Invalid wipe options" });
          return;
        }

        const outcome = await deps.onWipeUserData(parsed.data);
        deps.logger?.info("registered user data wiped via local panel", {
          loggedOut: outcome.sessionReset.loggedOut,
          removedSessionDirs: outcome.sessionReset.removedPaths.length,
          restarted: outcome.sessionReset.restarted,
          clearDatabase: parsed.data.clearDatabase,
          clearDomainLists: parsed.data.clearDomainLists,
        });
        sendJson(res, 200, {
          ok: true,
          message:
            "Kayıtlı kişinin oturum ve verileri silindi. Yeni bağlantı için terminal penceresindeki QR kodunu okutun.",
          session: deps.getSessionStatus(),
          stats: deps.getStats(),
          reset: {
            loggedOut: outcome.sessionReset.loggedOut,
            restarted: outcome.sessionReset.restarted,
            databaseCleared: Boolean(outcome.databaseReport),
          },
        });
        return;
      }

      sendJson(res, 404, { ok: false, error: "Not found" });
    } catch (err) {
      deps.logger?.error("control panel request failed", { error: err });
      if (!res.headersSent) {
        sendJson(res, 500, { ok: false, error: "Internal panel error" });
      } else {
        res.end();
      }
    }
  });

  try {
    boundPort = await listenLoopback(server, deps.port);
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === "EADDRINUSE" && deps.port !== 0) {
      boundPort = await listenLoopback(server, 0);
      deps.logger?.warn("configured panel port busy; bound to an ephemeral port instead", {
        requestedPort: deps.port,
        actualPort: boundPort,
      });
    } else {
      throw err;
    }
  }
  server.unref?.();

  let closed = false;
  return {
    host: PANEL_HOST,
    port: boundPort,
    url: `http://${PANEL_HOST}:${boundPort}`,
    stop(): Promise<void> {
      if (closed) return Promise.resolve();
      closed = true;
      return new Promise<void>((resolveStop) => {
        server.close(() => resolveStop());
      });
    },
  };
}

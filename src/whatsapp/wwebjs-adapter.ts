// whatsapp-web.js adapter. Isolates the unofficial WhatsApp Web client behind WhatsAppAdapter so no
// library types leak into core moderation or policy modules (see ARCHITECTURE.md and API_INTEGRATION.md).
import { existsSync } from "node:fs";
import { rm } from "node:fs/promises";
import { createRequire } from "node:module";
import { basename, dirname, join, parse, resolve, sep } from "node:path";
import type {
  DeletionResult,
  GroupMessage,
  GroupMessageHandler,
  MessageRef,
  WhatsAppAdapter,
} from "./whatsapp-adapter.interface.js";

interface WwebjsMessage {
  id: { _serialized?: string; fromMe?: boolean; remote?: unknown; id?: string; participant?: unknown };
  from: string;
  /** Chat the message was sent to; for messages sent by the linked account itself this is the group id. */
  to?: string;
  author?: string;
  body: string;
  timestamp: number;
  fromMe?: boolean;
  type?: string;
  delete(everyone?: boolean): Promise<void>;
  getChat?(): Promise<{ name?: string }>;
  getContact?(): Promise<{ pushname?: string; name?: string; number?: string }>;
  _data?: {
    notifyName?: string;
    author?: unknown;
    from?: unknown;
    to?: unknown;
    id?: { _serialized?: string; fromMe?: boolean; remote?: unknown; id?: string; participant?: unknown };
  };
}

interface WwebjsParticipant {
  id: { _serialized: string };
  isAdmin?: boolean;
  isSuperAdmin?: boolean;
}

interface WwebjsChat {
  isGroup?: boolean;
  participants?: WwebjsParticipant[];
}

interface WwebjsClient {
  on(event: string, listener: (...args: never[]) => void): unknown;
  initialize(): Promise<void>;
  destroy(): Promise<void>;
  logout?(): Promise<void>;
  info?: { wid?: { user?: string; _serialized?: string } };
  getChatById(id: string): Promise<WwebjsChat>;
  getMessageById?(id: string): Promise<WwebjsMessage | null | undefined>;
  sendMessage(chatId: string, text: string): Promise<unknown>;
  /** Puppeteer browser handle when running against WhatsApp Web. */
  pupBrowser?: {
    close?: () => Promise<void>;
    process?: () => { killed?: boolean; kill?: (signal?: NodeJS.Signals | number) => boolean } | null;
    once?: (event: "disconnected", listener: () => void) => unknown;
  };
  /** Puppeteer page of the WhatsApp Web session (diagnostics and graceful teardown). */
  pupPage?: {
    evaluate(fn: (...args: never[]) => unknown, ...args: unknown[]): Promise<unknown>;
    removeAllListeners?: (event?: string) => unknown;
    /** "error" is emitted when the tab itself crashes. */
    once?: (event: "error", listener: () => void) => unknown;
  };
}

export interface WwebjsModule {
  Client: new (options: unknown) => WwebjsClient;
  LocalAuth: new (options?: unknown) => unknown;
}

export type WwebjsLoader = () => Promise<WwebjsModule>;

/** Default loader: dynamic import with a variable specifier, so the package stays optional. */
export const defaultWwebjsLoader: WwebjsLoader = async () => {
  const specifier = "whatsapp-web.js";
  try {
    const mod = (await import(specifier)) as WwebjsModule & { default?: WwebjsModule };
    return mod.default ?? mod;
  } catch (err) {
    throw new Error(
      `whatsapp-web.js could not be loaded (is it installed? run "npm install whatsapp-web.js"): ${
        err instanceof Error ? err.message : String(err)
      }`,
    );
  }
};

export interface WwebjsAdapterOptions {
  loader?: WwebjsLoader;
  /** Directory for LocalAuth session files. Must be protected and git-ignored. */
  sessionPath?: string;
  /** Optional explicit Chrome/Chromium/Edge binary path; auto-detected from system browsers when omitted. */
  executablePath?: string;
  /** Passes --no-sandbox / --disable-setuid-sandbox to Chromium (for restricted Linux server environments). */
  noSandbox?: boolean;
  /**
   * Called with the raw QR payload during first login.
   * The payload links the WhatsApp account to this bot: never log or store it.
   */
  onQr?: (qr: string) => void;
  /**
   * Whether a message text needs the group name and sender identity. They cost several page calls (the library's
   * getChat also re-queries the whole group from the server), so they are skipped when this returns false.
   * Default: always looked up.
   */
  needsDetails?: (text: string) => boolean;
  /** Also writes a debug line for every ignored message (private chats, status updates, ...). */
  debug?: boolean;
  /** Wait before the first reconnect attempt; doubles per failed attempt up to `maxMs`. */
  reconnect?: { initialMs: number; maxMs: number };
}

const DEFAULT_RECONNECT = { initialMs: 5_000, maxMs: 5 * 60_000 };

/** WhatsApp has blocked the account: retrying cannot help and could make it worse. */
const BLOCKED_STATES: ReadonlySet<unknown> = new Set(["TOS_BLOCK", "SMB_TOS_BLOCK"]);

/** Longest wait for the optional group name / sender identity of one message. */
const DETAILS_TIMEOUT_MS = 3000;

const isGroupId = (id: string): boolean => id.endsWith("@g.us");

export function jidText(v: unknown): string | undefined {
  if (typeof v === "string" && v.length > 0) return v;
  if (v && typeof v === "object") {
    const o = v as { _serialized?: unknown; user?: unknown; server?: unknown };
    if (
      typeof o._serialized === "string" &&
      o._serialized.length > 0 &&
      !o._serialized.startsWith("undefined_")
    ) {
      return o._serialized;
    }
    if (
      (typeof o.user === "string" || typeof o.user === "number") &&
      String(o.user).length > 0 &&
      typeof o.server === "string" &&
      o.server.length > 0
    ) {
      return `${String(o.user)}@${o.server}`;
    }
  }
  return undefined;
}

export function extractSenderId(msg: Pick<WwebjsMessage, "author" | "id" | "_data">): string | undefined {
  const direct =
    jidText(msg.author) ??
    jidText(msg._data?.author) ??
    jidText(msg.id?.participant) ??
    jidText(msg._data?.id?.participant);
  if (direct) return direct;

  const ser = msg.id?._serialized ?? msg._data?.id?._serialized;
  if (typeof ser === "string") {
    const match = /^(?:true|false)_[^_]+@g\.us_[^_]+_([^_]+@[^_]+)$/.exec(ser);
    if (match?.[1]) return match[1];
  }
  return undefined;
}

/**
 * `id._serialized` is missing with some WhatsApp Web versions (observed live: undefined). Falls back to
 * rebuilding `fromMe_remote_id[_participant]`, the format getMessageById expects (ASSUMPTION, unverified).
 */
/** Error message plus the first stack frames; page-side errors can be just "r" without the stack. */
export function describeError(err: unknown): string {
  if (!(err instanceof Error)) return String(err);
  const frames = (err.stack ?? "").split("\n").slice(1, 4).map((l) => l.trim()).join(" <- ");
  return frames ? `${err.message} [${frames}]` : err.message;
}

export function extractMessageId(id: WwebjsMessage["id"] | undefined, author?: string): string | undefined {
  if (!id) return undefined;
  if (typeof id._serialized === "string" && id._serialized.length > 0) return id._serialized;
  const remote = jidText(id.remote);
  if (typeof id.fromMe !== "boolean" || !remote || typeof id.id !== "string" || id.id.length === 0) return undefined;
  const participant = jidText(id.participant) ?? (isGroupId(remote) ? author : undefined);
  return `${id.fromMe}_${remote}_${id.id}${participant ? `_${participant}` : ""}`;
}

export type AdapterConnectionState =
  | "stopped"
  | "starting"
  | "qr_pending"
  | "authenticated"
  | "ready"
  | "disconnected"
  | "reconnecting"
  | "auth_failure"
  | "resetting";

export interface AdapterSessionStatus {
  state: AdapterConnectionState;
  /** Masked account digits (e.g. "+90****67") when connected; never exposes full phone or session secrets. */
  linkedAccountMasked?: string;
  hasSavedSessionFiles: boolean;
  updatedAt: string;
}

export interface SessionResetResult {
  loggedOut: boolean;
  removedPaths: string[];
  restarted: boolean;
}

export function maskAccountId(raw: string | undefined): string | undefined {
  if (!raw) return undefined;
  const digits = raw.split("@")[0]!.replace(/\D/g, "");
  if (digits.length >= 6) {
    return `+${digits.slice(0, 2)}****${digits.slice(-2)}`;
  }
  return digits.length > 0 ? "+****" : undefined;
}

/** Refuses filesystem root, current working directory, its ancestors, or project source folders. */
export function isSafeSessionDirectory(targetPath: string, baseCwd = process.cwd()): boolean {
  const trimmed = targetPath.trim();
  if (trimmed.length === 0) return false;
  const abs = resolve(baseCwd, trimmed);
  const cwd = resolve(baseCwd);
  const root = parse(abs).root;
  if (abs === root || abs === cwd) return false;
  if (cwd.startsWith(`${abs}${sep}`)) return false;
  if (existsSync(join(abs, "package.json")) || existsSync(join(abs, "src"))) return false;
  return true;
}

async function runTimed(op: Promise<unknown> | undefined, timeoutMs: number): Promise<boolean> {
  if (!op) return false;
  let timer: NodeJS.Timeout | undefined;
  try {
    const timedOut = new Promise<"timeout">((r) => {
      timer = setTimeout(() => r("timeout"), timeoutMs);
      timer.unref?.();
    });
    const res = await Promise.race([op.then(() => "ok" as const), timedOut]);
    return res === "ok";
  } catch {
    return false;
  } finally {
    if (timer) clearTimeout(timer);
  }
}

/** Result of `work`, or `fallback` when it rejects or takes longer than `ms`. Never throws. */
async function timeBoxed<T>(work: Promise<T>, ms: number, fallback: T): Promise<T> {
  let timer: NodeJS.Timeout | undefined;
  const timeout = new Promise<T>((r) => {
    timer = setTimeout(() => r(fallback), ms);
    timer.unref();
  });
  try {
    return await Promise.race([work, timeout]);
  } catch {
    return fallback;
  } finally {
    clearTimeout(timer);
  }
}

/** Retries directory deletion across Windows file-handle release delays (EBUSY / EPERM / ENOTEMPTY). */
async function removeDirectoryWithRetries(absPath: string, attempts = 20, delayMs = 250): Promise<boolean> {
  for (let i = 0; i < attempts; i++) {
    if (!existsSync(absPath)) return true;
    try {
      await rm(absPath, { recursive: true, force: true });
      if (!existsSync(absPath)) return true;
    } catch {
      // Chromium child processes on Windows may hold `session/lockfile` briefly after browser.close()
    }
    if (i < attempts - 1) {
      await new Promise((r) => setTimeout(r, delayMs));
    }
  }
  return !existsSync(absPath);
}

/**
 * Resolves a usable Chromium/Chrome/Edge executable when Puppeteer's bundled browser cache is absent.
 * Explicit `configuredPath` always wins; if Puppeteer's bundled binary exists on disk, returns undefined
 * so Puppeteer uses its default; otherwise falls back to an installed system Chromium browser.
 */
export function resolveBrowserExecutablePath(
  configuredPath?: string,
  checkExists: (p: string) => boolean = existsSync,
  hasBundledBrowser?: () => boolean,
): string | undefined {
  const explicit = configuredPath?.trim();
  if (explicit) return explicit;

  const bundledOk =
    hasBundledBrowser?.() ??
    (() => {
      try {
        const req = createRequire(import.meta.url);
        const pup = req("puppeteer") as { executablePath?: () => string };
        const p = pup.executablePath?.();
        return typeof p === "string" && p.length > 0 && checkExists(p);
      } catch {
        return false;
      }
    })();
  if (bundledOk) return undefined;

  const localAppData = process.env.LOCALAPPDATA;
  const candidates =
    process.platform === "win32"
      ? [
          "C:\\Program Files\\Google\\Chrome\\Application\\chrome.exe",
          "C:\\Program Files (x86)\\Google\\Chrome\\Application\\chrome.exe",
          ...(localAppData ? [`${localAppData}\\Google\\Chrome\\Application\\chrome.exe`] : []),
          "C:\\Program Files (x86)\\Microsoft\\Edge\\Application\\msedge.exe",
          "C:\\Program Files\\Microsoft\\Edge\\Application\\msedge.exe",
          ...(localAppData ? [`${localAppData}\\Microsoft\\Edge\\Application\\msedge.exe`] : []),
        ]
      : process.platform === "darwin"
        ? [
            "/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
            "/Applications/Chromium.app/Contents/MacOS/Chromium",
            "/Applications/Microsoft Edge.app/Contents/MacOS/Microsoft Edge",
          ]
        : [
            "/usr/bin/google-chrome-stable",
            "/usr/bin/google-chrome",
            "/usr/bin/chromium",
            "/usr/bin/chromium-browser",
            "/snap/bin/chromium",
          ];

  return candidates.find((c) => checkExists(c));
}

// whatsapp-web.js 1.34.7 defaults to an outdated Chrome/101 User-Agent, which causes modern WhatsApp Web
// on fresh unauthenticated profiles to serve an "Update Chrome" fallback page (where `window.Debug.VERSION`
// exists but `window.require('WAWebSocketModel')` returns null). Override with a current desktop Chrome UA.
const MODERN_WHATSAPP_USER_AGENT =
  "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/136.0.0.0 Safari/537.36";

export class WwebjsAdapter implements WhatsAppAdapter {
  private handler: GroupMessageHandler | undefined;
  private client: WwebjsClient;
  private generation = 0;
  private connectionState: AdapterConnectionState = "stopped";
  private linkedAccountMasked: string | undefined;
  private updatedAt: string = new Date().toISOString();
  private resetInFlight: Promise<SessionResetResult> | undefined;
  private reconnectTimer: NodeJS.Timeout | undefined;
  private reconnectAttempts = 0;

  private constructor(
    client: WwebjsClient,
    private readonly mod: WwebjsModule,
    private readonly options: WwebjsAdapterOptions,
    private readonly resolvedExecutablePath: string | undefined,
  ) {
    this.client = client;
  }

  /** Loads the library and builds the client. Does not connect; call `start()` to initialize. */
  static async create(options: WwebjsAdapterOptions = {}): Promise<WwebjsAdapter> {
    const mod = await (options.loader ?? defaultWwebjsLoader)();
    const resolvedExecutablePath =
      options.loader === undefined || options.executablePath !== undefined
        ? resolveBrowserExecutablePath(options.executablePath)
        : undefined;
    if (resolvedExecutablePath && options.loader === undefined) {
      process.stderr.write(
        `${JSON.stringify({ level: "info", msg: "using browser executable", browser: basename(resolvedExecutablePath) })}\n`,
      );
    }
    const client = WwebjsAdapter.buildClient(mod, options, resolvedExecutablePath);
    const adapter = new WwebjsAdapter(client, mod, options, resolvedExecutablePath);
    adapter.attach(client, ++adapter.generation, options.onQr);
    return adapter;
  }

  private static buildClient(
    mod: WwebjsModule,
    options: WwebjsAdapterOptions,
    executablePath: string | undefined,
  ): WwebjsClient {
    const puppeteer: Record<string, unknown> = {};
    if (executablePath) puppeteer.executablePath = executablePath;
    if (options.noSandbox) puppeteer.args = ["--no-sandbox", "--disable-setuid-sandbox"];

    // Guard LocalAuth.logout against Windows EBUSY crashes: whatsapp-web.js calls `authStrategy.logout()`
    // inside an unawaited `framenavigated` listener (`post_logout=1`) while Chromium is STILL open and
    // holding `session/lockfile`. Catching here stops an unhandled rejection crash; `performReset`
    // removes the directory after the browser process fully exits.
    const authStrategy = new mod.LocalAuth(
      options.sessionPath ? { dataPath: options.sessionPath } : undefined,
    ) as { logout?: () => Promise<void> };
    if (typeof authStrategy.logout === "function") {
      const origLogout = authStrategy.logout.bind(authStrategy);
      authStrategy.logout = async () => {
        try {
          await origLogout();
        } catch (err) {
          process.stderr.write(
            `${JSON.stringify({
              level: "warn",
              msg: "deferred session cleanup until browser exit",
              reason: describeError(err).slice(0, 140),
            })}\n`,
          );
        }
      };
    }

    const client = new mod.Client({
      authStrategy,
      userAgent: MODERN_WHATSAPP_USER_AGENT,
      ...(Object.keys(puppeteer).length > 0 ? { puppeteer } : {}),
    });

    // whatsapp-web.js `Client.inject()` only polls `window.Debug?.VERSION != undefined` before calling
    // `ExposeAuthStore()`, which immediately reads `window.require('WAWebSocketModel').Socket`. On a cold
    // profile cache, `Debug.VERSION` is defined in the initial HTML before lazy WAWeb chunks register,
    // making `window.require('WAWebSocketModel')` return `null` ("Cannot read properties of null (reading 'Socket')").
    // Wait until the required WhatsApp Web modules are actually registered before running `origInject()`.
    const internalClient = client as WwebjsClient & { inject?: () => Promise<void> };
    if (typeof internalClient.inject === "function") {
      const origInject = internalClient.inject.bind(internalClient);
      internalClient.inject = async () => {
        const page = internalClient.pupPage;
        if (page) {
          const startMs = Date.now();
          const hardDeadline = startMs + 45_000;
          let coreReadyAt: number | undefined;
          let readyForInject = false;
          let lastProbe = "no probe";

          while (Date.now() < hardDeadline) {
            try {
              const probe = (await page.evaluate((() => {
                const w = window as unknown as {
                  Debug?: { VERSION?: string };
                  require?: (name: string) => Record<string, unknown> | null | undefined;
                };
                if (!w.Debug?.VERSION || typeof w.require !== "function") {
                  return "waiting:bootstrap";
                }
                const tryReq = (name: string): Record<string, unknown> | null => {
                  try {
                    return w.require!(name) ?? null;
                  } catch {
                    return null;
                  }
                };
                const sock = tryReq("WAWebSocketModel");
                const cmd = tryReq("WAWebCmd");
                const conn = tryReq("WAWebConnModel");
                const offline = tryReq("WAWebOfflineHandler");
                const b64 = tryReq("WABase64");
                const coreOk = Boolean(
                  sock?.Socket && cmd?.Cmd && conn?.Conn && offline?.OfflineMessageHandler && b64,
                );
                if (!coreOk) {
                  const snippet = (document.body?.innerText ?? "").replace(/\s+/g, " ").trim().slice(0, 80);
                  return `waiting:core(sock=${Boolean(sock?.Socket)},cmd=${Boolean(cmd?.Cmd)},conn=${Boolean(conn?.Conn)},page=${JSON.stringify(snippet)})`;
                }
                const regOk = Boolean(
                  tryReq("WAWebCompanionRegClientUtils") &&
                    tryReq("WAWebAdvSignatureApi") &&
                    tryReq("WAWebUserPrefsInfoStore") &&
                    tryReq("WAWebSignalStoreApi") &&
                    tryReq("WAWebUserPrefsMultiDevice"),
                );
                return regOk ? "ready:all" : "ready:core";
              }) as never)) as string;

              lastProbe = probe;
              if (probe === "ready:all") {
                readyForInject = true;
                break;
              }
              if (probe === "ready:core") {
                coreReadyAt ??= Date.now();
                if (Date.now() - coreReadyAt >= 6_000) {
                  readyForInject = true;
                  break;
                }
              }
            } catch {
              // page is mid-navigation; keep polling
            }
            await new Promise((r) => setTimeout(r, 250));
          }

          if (!readyForInject) {
            throw new Error(`WhatsApp Web modules did not load in time (${lastProbe})`);
          }
        }
        return origInject();
      };
    }

    return client;
  }

  private setState(gen: number, next: AdapterConnectionState): void {
    if (gen !== this.generation) return;
    this.connectionState = next;
    this.updatedAt = new Date().toISOString();
  }

  getSessionStatus(): AdapterSessionStatus {
    const hasSavedSessionFiles = Boolean(this.options.sessionPath && existsSync(this.options.sessionPath));
    return {
      state: this.connectionState,
      ...(this.linkedAccountMasked ? { linkedAccountMasked: this.linkedAccountMasked } : {}),
      hasSavedSessionFiles,
      updatedAt: this.updatedAt,
    };
  }

  async start(): Promise<void> {
    const gen = this.generation;
    if (this.connectionState === "stopped") this.setState(gen, "starting");
    await this.initializeClient(this.client, gen);
  }

  /** Connects and then watches the browser: a crashed Chromium emits no whatsapp-web.js event at all. */
  private async initializeClient(client: WwebjsClient, gen: number): Promise<void> {
    await client.initialize();
    const onLost = (what: string) => (): void => {
      if (gen !== this.generation) return;
      process.stderr.write(`${JSON.stringify({ level: "warn", msg: `${what} closed unexpectedly` })}\n`);
      this.scheduleReconnect(gen);
    };
    client.pupBrowser?.once?.("disconnected", onLost("browser"));
    client.pupPage?.once?.("error", onLost("whatsapp page"));
  }

  /**
   * Without this a dropped connection leaves the process running while the groups are unprotected. The timer is
   * deliberately not unref'd: it may be the only thing keeping the process alive.
   */
  private scheduleReconnect(gen: number): void {
    if (gen !== this.generation || this.reconnectTimer || this.resetInFlight) return;
    const { initialMs, maxMs } = this.options.reconnect ?? DEFAULT_RECONNECT;
    const delayMs = Math.min(initialMs * 2 ** Math.min(this.reconnectAttempts, 20), maxMs);
    this.reconnectAttempts++;
    this.setState(gen, "reconnecting");
    process.stderr.write(
      `${JSON.stringify({ level: "warn", msg: "whatsapp reconnect scheduled", attempt: this.reconnectAttempts, delayMs })}\n`,
    );
    this.reconnectTimer = setTimeout(() => {
      this.reconnectTimer = undefined;
      if (gen === this.generation) void this.reconnect();
    }, delayMs);
  }

  private cancelReconnect(): void {
    clearTimeout(this.reconnectTimer);
    this.reconnectTimer = undefined;
  }

  /** Replaces the dead client with a new one on the same saved session. Never rejects. */
  private async reconnect(): Promise<void> {
    const gen = ++this.generation; // late events of the old client are ignored from here on
    this.selfIds.clear();
    this.idShimInstalled = false;
    await this.closeClient(this.client);
    if (gen !== this.generation) return; // stopped or reset meanwhile
    try {
      const client = WwebjsAdapter.buildClient(this.mod, this.options, this.resolvedExecutablePath);
      this.client = client;
      this.attach(client, gen, this.options.onQr);
      await this.initializeClient(client, gen);
      if (gen !== this.generation) await this.closeClient(client);
    } catch (err) {
      if (gen !== this.generation) return;
      process.stderr.write(
        `${JSON.stringify({ level: "error", msg: "whatsapp reconnect failed", error: describeError(err) })}\n`,
      );
      this.scheduleReconnect(gen);
    }
  }

  /** Closes a client and makes sure its browser process is gone (it would keep the session folder locked). */
  private async closeClient(client: WwebjsClient): Promise<void> {
    await runTimed(client.destroy(), 6000);
    try {
      const browserProc = client.pupBrowser?.process?.();
      if (browserProc && !browserProc.killed) browserProc.kill?.();
    } catch {
      // ignore if already exited
    }
  }

  async stop(): Promise<void> {
    this.generation++;
    this.cancelReconnect();
    this.connectionState = "stopped";
    this.linkedAccountMasked = undefined;
    this.updatedAt = new Date().toISOString();
    await this.client.destroy();
  }

  /**
   * Logs out the linked WhatsApp session (best effort), destroys the client, deletes saved session/cache
   * directories on disk, clears cached account identifiers, and optionally starts a fresh client so a new
   * QR code is emitted in the terminal.
   */
  async resetSession(opts: { restart?: boolean } = {}): Promise<SessionResetResult> {
    if (this.resetInFlight) return this.resetInFlight;
    const task = this.performReset(opts.restart !== false);
    this.resetInFlight = task;
    try {
      return await task;
    } finally {
      this.resetInFlight = undefined;
    }
  }

  private async performReset(restart: boolean): Promise<SessionResetResult> {
    const oldClient = this.client;
    this.generation++;
    this.cancelReconnect();
    this.reconnectAttempts = 0;
    this.connectionState = "resetting";
    this.linkedAccountMasked = undefined;
    this.selfIds.clear();
    this.idShimInstalled = false;
    this.updatedAt = new Date().toISOString();

    // If running a real Puppeteer page, remove `framenavigated` listeners first so whatsapp-web.js
    // does not trigger LocalAuth.logout() while Chrome still holds `session/lockfile` on Windows.
    let loggedOut = false;
    if (oldClient.pupPage) {
      try {
        oldClient.pupPage.removeAllListeners?.("framenavigated");
      } catch {
        // optional
      }
      loggedOut = await runTimed(
        oldClient.pupPage.evaluate((() => {
          const w = window as unknown as { require?: (n: string) => { Socket?: { logout?: () => unknown } } };
          return w.require?.("WAWebSocketModel")?.Socket?.logout?.();
        }) as never),
        3000,
      );
      if (loggedOut) {
        await new Promise((r) => setTimeout(r, 250));
      }
    } else if (oldClient.logout) {
      loggedOut = await runTimed(oldClient.logout(), 5000);
    }

    await this.closeClient(oldClient);

    const removedPaths: string[] = [];
    if (this.options.sessionPath) {
      const candidates = [
        this.options.sessionPath,
        join(dirname(resolve(this.options.sessionPath)), ".wwebjs_cache"),
      ];
      for (const candidate of candidates) {
        if (!isSafeSessionDirectory(candidate)) continue;
        const abs = resolve(candidate);
        if (!existsSync(abs)) continue;
        const removed = await removeDirectoryWithRetries(abs, 20, 250);
        if (!removed) {
          throw new Error(
            "Oturum klasoru baska bir islem tarafindan kilitli kaldi; acik kalan Chrome pencerelerini kapatip tekrar deneyin.",
          );
        }
        removedPaths.push(candidate);
      }
    }

    if (!restart) {
      this.connectionState = "stopped";
      this.updatedAt = new Date().toISOString();
      return { loggedOut, removedPaths, restarted: false };
    }

    const nextClient = WwebjsAdapter.buildClient(this.mod, this.options, this.resolvedExecutablePath);
    this.client = nextClient;
    const gen = ++this.generation;
    this.attach(nextClient, gen, this.options.onQr);
    this.setState(gen, "starting");

    const initPromise = this.initializeClient(nextClient, gen).catch((err) => {
      this.setState(gen, "disconnected");
      process.stderr.write(
        `${JSON.stringify({ level: "error", msg: "whatsapp re-initialize failed", error: describeError(err) })}\n`,
      );
      this.scheduleReconnect(gen);
    });
    // Fast clients (and unit-test fakes) finish immediately; real Chromium launch continues asynchronously.
    await runTimed(initPromise, 2500);
    return { loggedOut, removedPaths, restarted: true };
  }

  onGroupMessage(handler: GroupMessageHandler): void {
    this.handler = handler;
  }

  private attach(client: WwebjsClient, gen: number, onQr?: (qr: string) => void): void {
    client.on("qr", ((qr: string) => {
      if (gen !== this.generation) return;
      this.setState(gen, "qr_pending");
      if (onQr) {
        try {
          onQr(qr);
        } catch {
          // a failing QR display must never break the client
        }
      }
    }) as never);
    // Connection lifecycle, logged to stderr without any identifiers or content.
    let ready = false;
    for (const ev of ["authenticated", "ready", "auth_failure", "disconnected", "change_state"]) {
      client.on(ev, ((detail?: unknown) => {
        if (gen !== this.generation) return;
        const extra = typeof detail === "string" ? { detail: detail.slice(0, 80) } : {};
        process.stderr.write(`${JSON.stringify({ level: "info", msg: `whatsapp ${ev}`, ...extra })}\n`);
        if (ev === "authenticated") {
          this.setState(gen, "authenticated");
          // The library swallows errors thrown while it finishes initialization after "authenticated";
          // if "ready" never follows, report where the page state stopped.
          const timer = setTimeout(() => {
            if (!ready && gen === this.generation) void this.reportReadyStall();
          }, 45_000);
          timer.unref();
        } else if (ev === "ready") {
          ready = true;
          this.reconnectAttempts = 0;
          this.linkedAccountMasked = maskAccountId(client.info?.wid?.user ?? client.info?.wid?._serialized);
          this.setState(gen, "ready");
        } else if (ev === "auth_failure") {
          this.linkedAccountMasked = undefined;
          this.setState(gen, "auth_failure");
        } else if (ev === "disconnected") {
          this.linkedAccountMasked = undefined;
          this.setState(gen, "disconnected");
          if (BLOCKED_STATES.has(detail)) {
            this.generation++; // the library closes the browser next; that must not trigger a reconnect
            process.stderr.write(
              `${JSON.stringify({ level: "error", msg: "whatsapp blocked this account; not reconnecting", detail })}\n`,
            );
          } else if (detail !== "LOGOUT") {
            this.scheduleReconnect(gen);
          } else if (!this.resetInFlight) {
            // Remote logout (from phone) or invalidated saved session: close browser, wipe lockfile/session, and emit a new QR.
            void this.resetSession({ restart: true }).catch((err) => {
              process.stderr.write(
                `${JSON.stringify({ level: "warn", msg: "auto session reset after logout failed", error: describeError(err) })}\n`,
              );
            });
          }
        }
      }) as never);
    }
    // Commands typed by the linked bot account itself. "message" never fires for outgoing messages,
    // "message_create" does. ONLY group messages starting with "/" are delivered; everything else sent
    // by the account is ignored (including the bot's own alerts, which never start with "/").
    client.on("message_create", (async (msg: WwebjsMessage) => {
      if (gen !== this.generation) return;
      const handler = this.handler;
      const groupId = jidText(msg.to) ?? jidText(msg._data?.to) ?? jidText(msg.id?.remote);
      if (!msg.fromMe || !handler || !groupId || !isGroupId(groupId)) return;
      if (!(msg.body ?? "").trimStart().startsWith("/")) return;
      const selfId = jidText(msg.from) ?? jidText(msg._data?.from) ?? "self@c.us";
      this.selfIds.add(selfId);
      this.linkedAccountMasked ??= maskAccountId(selfId);
      const extractedId = extractMessageId(msg.id ?? msg._data?.id, selfId);
      await handler({
        groupId,
        senderId: selfId,
        messageId: extractedId ?? "",
        body: msg.body,
        timestamp: new Date(msg.timestamp * 1000),
      });
    }) as never);
    // Incoming group messages (media captions also arrive in `body`).
    client.on("message", (async (msg: WwebjsMessage) => {
      if (gen !== this.generation) return;
      const handler = this.handler;
      const groupId = jidText(msg.from) ?? jidText(msg._data?.from) ?? jidText(msg.id?.remote) ?? "";
      const senderId = extractSenderId(msg);
      if (msg.fromMe || !isGroupId(groupId) || !senderId || !handler) {
        if (!this.options.debug) return;
        // Why an incoming message was ignored (booleans only, no identifiers or content).
        process.stderr.write(
          `${JSON.stringify({
            level: "debug",
            msg: "message ignored",
            fromMe: msg.fromMe === true,
            isGroup: isGroupId(groupId),
            hasAuthor: Boolean(senderId),
            hasHandler: Boolean(handler),
            type: msg.type ?? "unknown",
          })}\n`,
        );
        return;
      }
      const extractedId = extractMessageId(msg.id ?? msg._data?.id, senderId);
      // Never skip moderation because the id is missing: the message is still analyzed, and the failed
      // deletion is reported (deleteMessageForEveryone rejects an empty id).
      const messageId = extractedId ?? "";
      if (extractedId === undefined) {
        // Key names only (no values) so the shape of the id can be diagnosed without leaking identifiers.
        const keys = msg.id && typeof msg.id === "object" ? Object.keys(msg.id) : [];
        process.stderr.write(`${JSON.stringify({ level: "warn", msg: "message id unavailable", idKeys: keys })}\n`);
      }
      // Resolved BEFORE the handler runs (the handler is what deletes the message). Best effort, time-boxed.
      // Both lookups finish (or time out) first: getChat also refreshes the participant list used by isSenderAdmin.
      const [groupName, who] = this.wantsDetails(msg.body ?? "")
        ? await Promise.all([this.resolveGroupName(msg), this.resolveSender(senderId, msg)])
        : [undefined, {} as { name?: string; phone?: string }];
      const mapped: GroupMessage = {
        groupId,
        senderId,
        messageId,
        body: msg.body ?? "",
        timestamp: new Date(msg.timestamp * 1000),
        ...(groupName !== undefined ? { groupName } : {}),
        ...(who.name !== undefined ? { senderName: who.name } : {}),
        ...(who.phone !== undefined ? { senderPhone: who.phone } : {}),
      };
      await handler(mapped);
    }) as never);
  }

  private wantsDetails(text: string): boolean {
    try {
      return this.options.needsDetails?.(text) ?? true;
    } catch {
      return true;
    }
  }

  /** Best effort and time-boxed: the name is optional. */
  private resolveGroupName(msg: WwebjsMessage): Promise<string | undefined> {
    return timeBoxed((async () => (await msg.getChat?.())?.name)(), DETAILS_TIMEOUT_MS, undefined);
  }

  /**
   * Best-effort sender display name and phone number (digits). Reads the in-memory contact record first
   * (the library's contact helpers are unreliable on this WhatsApp Web version), then the library, then the
   * message's notify name. Never throws and never waits longer than 3 s. UNVERIFIED on live accounts:
   * the @lid -> phone-number mapping depends on WhatsApp having it available.
   */
  private async resolveSender(senderId: string, msg: WwebjsMessage): Promise<{ name?: string; phone?: string }> {
    const work = (async (): Promise<{ name?: string; phone?: string }> => {
      let name: string | undefined;
      let phone: string | undefined;
      const page = this.client.pupPage;
      if (page) {
        try {
          const r = await page.evaluate((async (id: string) => {
            const w = window as unknown as { require: (n: string) => Record<string, unknown> };
            const req = (n: string) => w.require(n);
            const text = (x: unknown): string | undefined => {
              if (x === null || x === undefined) return undefined;
              if (typeof x === "string") return x;
              const s = (x as { _serialized?: unknown })._serialized;
              if (typeof s === "string") return s;
              const t = String(x);
              return t && t !== "[object Object]" ? t : undefined;
            };
            const wid = (req("WAWebWidFactory") as { createWid: (s: string) => unknown }).createWid(id);
            const contact = (req("WAWebCollections") as { Contact?: { get: (k: unknown) => Record<string, unknown> | undefined } }).Contact?.get(wid);
            let pn: string | undefined = id.endsWith("@c.us") ? id : undefined;
            if (!pn) {
              try {
                pn = text((req("WAWebLidMigrationUtils") as { toPn?: (x: unknown) => unknown }).toPn?.(wid));
              } catch {
                pn = undefined;
              }
            }
            if (!pn || !pn.endsWith("@c.us")) pn = text(contact?.phoneNumber) ?? pn;
            const name = [contact?.pushname, contact?.name, contact?.shortName, contact?.notifyName].find(
              (v) => typeof v === "string" && v.trim().length > 0,
            );
            return { name: typeof name === "string" ? name : undefined, pn };
          }) as never, senderId);
          const o = r as { name?: string; pn?: string } | null;
          if (o?.name) name = o.name;
          if (o?.pn) phone = o.pn;
        } catch {
          // fall through to the library
        }
      }
      if (name === undefined || phone === undefined) {
        try {
          const c = await msg.getContact?.();
          name ??= c?.pushname || c?.name || undefined;
          phone ??= c?.number || undefined;
        } catch {
          // optional
        }
      }
      name ??= msg._data?.notifyName || undefined;
      const digits = phone ? phone.split("@")[0]!.replace(/\D/g, "") : "";
      return {
        ...(name ? { name } : {}),
        ...(digits.length >= 7 && digits.length <= 15 ? { phone: digits } : {}),
      };
    })();
    return timeBoxed(work, DETAILS_TIMEOUT_MS, {});
  }

  private async getGroupChat(groupId: string): Promise<WwebjsChat> {
    await this.ensureIdShim();
    try {
      return await this.client.getChatById(groupId);
    } catch (err) {
      const page = await this.pageDiagnostics(groupId);
      throw new Error(`getChatById failed: ${describeError(err)}${page ? ` | page: ${page}` : ""}`);
    }
  }

  /**
   * Fallback revoke ("delete for everyone") run inside the page, with the revoke type given explicitly.
   * Tries the newer then the older command signature. Returns "ok:<variant>" or the error summary.
   * Only called after the library's own delete failed, for a message policy has already decided to remove.
   */
  private async revokeWithExplicitType(messageId: string, groupId?: string): Promise<string> {
    const page = this.client.pupPage;
    if (!page) return "page unavailable";
    try {
      const result = await page.evaluate(
        (async (mid: string, gid: string) => {
          const w = window as unknown as { require: (n: string) => Record<string, unknown> };
          const req = (n: string) => w.require(n);
          const err = (e: unknown) =>
            `${(e as { name?: string })?.name}: ${String((e as { message?: string })?.message ?? e).slice(0, 90)}`;
          const widStr = (x: unknown): string => {
            if (!x) return "";
            if (typeof x === "string") return x;
            const o = x as { _serialized?: unknown; user?: unknown; server?: unknown };
            if (typeof o._serialized === "string" && !o._serialized.startsWith("undefined_")) return o._serialized;
            if ((typeof o.user === "string" || typeof o.user === "number") && typeof o.server === "string") {
              return `${String(o.user)}@${o.server}`;
            }
            return String(x);
          };

          const collections = req("WAWebCollections") as {
            Msg: {
              get: (k: string) => Record<string, unknown> | undefined;
              getModelsArray?: () => Array<Record<string, unknown>>;
            };
            Chat: {
              get: (k: unknown) => unknown;
              getModelsArray?: () => Array<Record<string, unknown>>;
            };
          };

          let msg = collections.Msg.get(mid);
          if (!msg && collections.Msg.getModelsArray) {
            // Serialized key may differ in participant form (@lid vs @c.us); match by (groupId, stanza id).
            const parts = mid.split("_");
            const stanzaId = parts.length >= 3 ? parts[2] : undefined;
            const targetRemote = gid || (parts.length >= 2 ? parts[1] : "");
            if (stanzaId) {
              const all = collections.Msg.getModelsArray();
              for (let i = all.length - 1; i >= 0; i--) {
                const candidate = all[i];
                const cid = candidate?.id as { id?: unknown; remote?: unknown } | undefined;
                if (cid?.id === stanzaId && (!targetRemote || widStr(cid.remote) === targetRemote)) {
                  msg = candidate;
                  break;
                }
              }
            }
          }
          if (!msg) return "message not in page";

          const remote = (msg.id as { remote?: unknown } | undefined)?.remote;
          const targetChatId = gid || widStr(remote);
          let chat = collections.Chat.get(remote) ?? (targetChatId ? collections.Chat.get(targetChatId) : undefined);
          if (!chat && targetChatId) {
            try {
              const wid = (req("WAWebWidFactory") as { createWid?: (s: string) => unknown }).createWid?.(targetChatId);
              if (wid) chat = collections.Chat.get(wid);
            } catch {
              // fallback scan below
            }
          }
          if (!chat && targetChatId && collections.Chat.getModelsArray) {
            chat = collections.Chat.getModelsArray().find((c) => widStr(c?.id) === targetChatId);
          }
          if (!chat) return "chat not in page";

          const fromMe = (msg.id as { fromMe?: boolean } | undefined)?.fromMe === true;
          const type = fromMe ? "Sender" : "Admin";
          const cmd = (req("WAWebCmd") as { Cmd: { sendRevokeMsgs: (...a: unknown[]) => Promise<unknown> } }).Cmd;
          const problems: string[] = [];
          try {
            await cmd.sendRevokeMsgs(chat, { list: [msg], type: "message" }, { clearMedia: true, type });
            return "ok:new-signature+type";
          } catch (e) {
            problems.push(`new: ${err(e)}`);
          }
          try {
            await cmd.sendRevokeMsgs(chat, [msg], { clearMedia: true, type });
            return "ok:old-signature+type";
          } catch (e) {
            problems.push(`old: ${err(e)}`);
          }
          return problems.join(" | ");
        }) as never,
        messageId,
        groupId ?? "",
      );
      return typeof result === "string" ? result.slice(0, 400) : "no result";
    } catch (e) {
      return `evaluate failed: ${describeError(e)}`.slice(0, 300);
    }
  }

  /** Read-back check directly in the page when `getMessageById` misses due to LID/c.us key mismatch. */
  private async isRevokedOrGoneInPage(messageId: string, groupId: string): Promise<boolean | null> {
    const page = this.client.pupPage;
    if (!page) return null;
    try {
      const state = await page.evaluate(
        ((mid: string, gid: string) => {
          const w = window as unknown as { require: (n: string) => Record<string, unknown> };
          const widStr = (x: unknown): string => {
            if (!x) return "";
            if (typeof x === "string") return x;
            const o = x as { _serialized?: unknown; user?: unknown; server?: unknown };
            if (typeof o._serialized === "string" && !o._serialized.startsWith("undefined_")) return o._serialized;
            if ((typeof o.user === "string" || typeof o.user === "number") && typeof o.server === "string") {
              return `${String(o.user)}@${o.server}`;
            }
            return String(x);
          };
          const msgs = (
            w.require("WAWebCollections") as {
              Msg: {
                get: (k: string) => Record<string, unknown> | undefined;
                getModelsArray?: () => Array<Record<string, unknown>>;
              };
            }
          ).Msg;
          let msg = msgs.get(mid);
          if (!msg && msgs.getModelsArray) {
            const parts = mid.split("_");
            const stanzaId = parts.length >= 3 ? parts[2] : undefined;
            const targetRemote = gid || (parts.length >= 2 ? parts[1] : "");
            if (stanzaId) {
              const all = msgs.getModelsArray();
              for (let i = all.length - 1; i >= 0; i--) {
                const candidate = all[i];
                const cid = candidate?.id as { id?: unknown; remote?: unknown } | undefined;
                if (cid?.id === stanzaId && (!targetRemote || widStr(cid.remote) === targetRemote)) {
                  msg = candidate;
                  break;
                }
              }
            }
          }
          if (!msg) return "gone";
          if (msg.type === "revoked" || msg.isRevoked === true) return "revoked";
          return "present";
        }) as never,
        messageId,
        groupId,
      );
      if (state === "gone" || state === "revoked") return true;
      if (state === "present") return false;
      return null;
    } catch {
      return null;
    }
  }

  /** Read-back polling after a delete (overridable for tests): 10 x 500 ms. */
  verifyAttempts = 10;
  verifyDelayMs = 500;

  private idShimInstalled = false;

  /**
   * Installs `_serialized` on a dedicated `MsgKey` class prototype ONLY when `msg.id` is NOT a plain object.
   * CRITICAL: Never define `_serialized` on `Object.prototype` — doing so pollutes `{}` across WhatsApp Web
   * and breaks `msg.author` / `Wid` serialization on subsequent messages.
   */
  private async ensureIdShim(): Promise<void> {
    if (this.idShimInstalled) return;
    const page = this.client.pupPage;
    if (!page) return;
    let outcome: string;
    try {
      const r = await page.evaluate((() => {
        const w = window as unknown as { require: (n: string) => Record<string, unknown> };
        const msgs = (w.require("WAWebCollections") as { Msg: { getModelsArray: () => Array<{ id?: Record<string, unknown> }> } }).Msg;
        const sample = msgs.getModelsArray().find((m) => m?.id && typeof m.id === "object")?.id;
        if (!sample) return "no sample message yet";
        if (typeof sample._serialized === "string") return "already present";
        const proto = Object.getPrototypeOf(sample) as object | null;
        if (!proto || proto === Object.prototype) {
          return "plain-object-skipped";
        }
        const text = (x: unknown): string => {
          if (x === null || x === undefined) return "";
          if (typeof x === "string") return x;
          if (typeof x === "object") {
            const o = x as { _serialized?: unknown; user?: unknown; server?: unknown };
            if (Object.prototype.hasOwnProperty.call(o, "_serialized") && typeof o._serialized === "string") {
              return o._serialized;
            }
            if ((typeof o.user === "string" || typeof o.user === "number") && typeof o.server === "string") {
              return `${String(o.user)}@${o.server}`;
            }
          }
          return String(x);
        };
        Object.defineProperty(proto, "_serialized", {
          configurable: true,
          get(this: { fromMe?: unknown; remote?: unknown; id?: unknown; participant?: unknown }) {
            if (typeof this.fromMe !== "boolean" || !this.remote || typeof this.id !== "string") {
              return undefined;
            }
            const remote = text(this.remote);
            const participant = remote.endsWith("@g.us") && this.participant ? `_${text(this.participant)}` : "";
            return `${String(this.fromMe)}_${remote}_${String(this.id)}${participant}`;
          },
        });
        const v = sample._serialized;
        return typeof v === "string" && /^(true|false)_.+@.+_.+/.test(v) ? "installed" : `installed (${typeof v})`;
      }) as never);
      outcome = typeof r === "string" ? r : "no result";
    } catch (e) {
      outcome = `failed: ${describeError(e)}`.slice(0, 200);
    }
    if (outcome === "installed" || outcome === "already present" || outcome === "plain-object-skipped") {
      this.idShimInstalled = true;
    }
    process.stderr.write(`${JSON.stringify({ level: "info", msg: "message id shim", outcome })}\n`);
  }

  /**
   * Replays the steps of the library's delete (message, chat, revoke permission) one by one to show which
   * one fails. Read-only: it never revokes anything. Never throws; returns "" when unavailable.
   */
  private async deleteDiagnostics(messageId: string): Promise<string> {
    const page = this.client.pupPage;
    if (!page) return "";
    try {
      const result = await page.evaluate((async (mid: string) => {
        const w = window as unknown as { require: (n: string) => Record<string, unknown> };
        const req = (n: string) => w.require(n);
        const out: string[] = [];
        const err = (e: unknown) => `${(e as { name?: string })?.name}: ${String((e as { message?: string })?.message ?? e).slice(0, 90)}`;
        let msg: Record<string, unknown> | undefined;
        try {
          msg = (req("WAWebCollections") as { Msg: { get: (k: string) => Record<string, unknown> | undefined } }).Msg.get(mid);
          out.push(`msg=${msg ? "found" : "none"}`);
        } catch (e) {
          out.push(`msgGet throws ${err(e)}`);
        }
        if (!msg) return out.join("; ");
        const mid2 = msg.id as { remote?: unknown; _serialized?: unknown } | undefined;
        out.push(`msgIdSerialized=${typeof mid2?._serialized}`);
        try {
          const chats = (req("WAWebCollections") as { Chat: { get: (k: unknown) => unknown } }).Chat;
          out.push(`chat=${chats.get(mid2?.remote) ? "found" : "none"}`);
        } catch (e) {
          out.push(`chatGet throws ${err(e)}`);
        }
        for (const fn of ["canSenderRevokeMsg", "canAdminRevokeMsg"]) {
          try {
            const cap = req("WAWebMsgActionCapability") as Record<string, (m: unknown) => unknown>;
            out.push(`${fn}=${typeof cap[fn] === "function" ? String(cap[fn]!(msg)) : "missing"}`);
          } catch (e) {
            out.push(`${fn} throws ${err(e)}`);
          }
        }
        try {
          const { Cmd } = req("WAWebCmd") as { Cmd?: { sendRevokeMsgs?: unknown } };
          out.push(`sendRevokeMsgs=${typeof Cmd?.sendRevokeMsgs}`);
        } catch (e) {
          out.push(`cmd throws ${err(e)}`);
        }
        return out.join("; ");
      }) as never, messageId);
      return typeof result === "string" ? result.slice(0, 600) : "";
    } catch {
      return "";
    }
  }

  /** Logs page-side state when "ready" did not arrive after "authenticated". Never throws. */
  private async reportReadyStall(): Promise<void> {
    let detail = "page unavailable";
    const page = this.client.pupPage;
    if (page) {
      try {
        const r = await page.evaluate((async () => {
          const w = window as unknown as {
            Debug?: { VERSION?: string };
            WWebJS?: unknown;
            require?: (name: string) => Record<string, unknown>;
          };
          const out: Record<string, unknown> = { waVersion: w.Debug?.VERSION ?? "unknown", wwebjsInjected: w.WWebJS !== undefined };
          try {
            const prefs = w.require?.("WAWebUserPrefsMeUser");
            out.getMaybeMePnUser = typeof prefs?.getMaybeMePnUser;
            out.getMaybeMeLidUser = typeof prefs?.getMaybeMeLidUser;
            const conn = w.require?.("WAWebConnModel") as { Conn?: { serialize?: unknown } } | undefined;
            out.connSerialize = typeof conn?.Conn?.serialize;
          } catch (e) {
            out.requireError = String((e as { message?: string })?.message ?? e).slice(0, 120);
          }
          // Modules used by the library's final listener setup (attachEventListeners).
          const mods: Record<string, unknown> = {};
          for (const name of [
            "WAWebCollections",
            "WAWebSocketModel",
            "WAWebSyncGatingUtils",
            "WAWebCallCollection",
            "WAWebCmd",
          ]) {
            try {
              const m = w.require?.(name) as Record<string, unknown> | undefined;
              mods[name] = m ? "ok" : "missing";
              if (name === "WAWebSyncGatingUtils" && m) {
                mods[name] = typeof m.isPlaceholderMessageResendEnabled;
              }
              if (name === "WAWebCallCollection" && m) {
                const key = Object.keys(m).find((k) => m[k] instanceof Map);
                mods[name] = `${typeof m.on}; mapKey=${key ?? "none"}`;
              }
            } catch (e) {
              mods[name] = `throws: ${String((e as { message?: string })?.message ?? e).slice(0, 60)}`;
            }
          }
          out.modules = mods;
          // Reproduce the library's first listener-setup step to see whether it throws here.
          try {
            const g = w.require?.("WAWebSyncGatingUtils") as Record<string, unknown>;
            out.gatingExtensible = Object.isExtensible(g);
            out.gatingFrozen = Object.isFrozen(g);
            out.gatingKeys = Object.keys(g).slice(0, 8);
            g.isPlaceholderMessageResendEnabled = () => true;
            out.gatingAssign = "ok";
          } catch (e) {
            const x = e as { name?: string; message?: string };
            out.gatingAssign = `throws ${x?.name}: ${String(x?.message ?? e).slice(0, 80)}`;
          }
          try {
            const c = w.require?.("WAWebCollections") as { Msg?: { on?: unknown }; Chat?: { on?: unknown } };
            out.msgOn = typeof c?.Msg?.on;
            out.chatOn = typeof c?.Chat?.on;
            const placeholder = w.require?.("WAWebNonMessageDataRequestPlaceholderMessageResendUtils") as
              | Record<string, unknown>
              | undefined;
            out.placeholderUtils = placeholder ? typeof placeholder.handlePlaceholderMsgsSeen : "missing";
          } catch (e) {
            out.collectionsProbe = `throws: ${String((e as { message?: string })?.message ?? e).slice(0, 80)}`;
          }
          return JSON.stringify(out);
        }) as never);
        detail = typeof r === "string" ? r : "no result";
      } catch (e) {
        detail = `evaluate failed: ${describeError(e)}`.slice(0, 300);
      }
    }
    process.stderr.write(`${JSON.stringify({ level: "error", msg: "whatsapp ready stalled after authenticated", detail })}\n`);

    // Retry the library's listener setup once and report the outcome. EXPERIMENT (unverified): if the first
    // attempt failed only because the page was not settled, this makes incoming messages flow.
    const lib = this.client as unknown as { attachEventListeners?: () => Promise<void>; info?: unknown };
    let retry: string;
    try {
      if (typeof lib.attachEventListeners !== "function") {
        retry = "attachEventListeners unavailable";
      } else {
        await lib.attachEventListeners();
        retry = "attachEventListeners retry ok";
      }
    } catch (e) {
      retry = `attachEventListeners retry failed: ${describeError(e)}`.slice(0, 400);
    }
    process.stderr.write(
      `${JSON.stringify({ level: "warn", msg: "ready stall retry", infoSet: lib.info !== undefined, retry })}\n`,
    );
  }

  /**
   * Re-runs the failing page call inside a try/catch to recover the page-side error (puppeteer drops its
   * stack) and reports the WhatsApp Web version. Never throws; returns "" when unavailable.
   */
  private async pageDiagnostics(groupId: string): Promise<string> {
    const page = this.client.pupPage;
    if (!page) return "";
    try {
      const result = await page.evaluate((async (id: string) => {
        const w = window as unknown as {
          Debug?: { VERSION?: string };
          WWebJS?: { getChat?: (id: string) => Promise<unknown> };
        };
        const version = w.Debug?.VERSION ?? "unknown";
        // Where does the chat lookup break? (no identifiers are returned, only types/counts/booleans)
        let lookup = "";
        try {
          const req = (w as unknown as { require: (n: string) => Record<string, unknown> }).require;
          const createWid = (req("WAWebWidFactory") as { createWid?: (s: string) => unknown }).createWid;
          const wid = createWid?.(id);
          const chats = (req("WAWebCollections") as {
            Chat?: { get?: (k: unknown) => unknown; getModelsArray?: () => Array<{ id?: { _serialized?: string } }> };
          }).Chat;
          const models = chats?.getModelsArray?.() ?? [];
          lookup =
            `widType=${typeof wid}; widSerialized=${typeof (wid as { _serialized?: unknown })?._serialized}; ` +
            `getByWid=${chats?.get?.(wid) ? "found" : "none"}; getByString=${chats?.get?.(id) ? "found" : "none"}; ` +
            `models=${models.length}; groupsInModels=${models.filter((m) => String(m?.id?._serialized).endsWith("@g.us")).length}; ` +
            `foundByScan=${models.some((m) => m?.id?._serialized === id)}; `;
        } catch (e) {
          lookup = `lookupProbe throws: ${String((e as { message?: string })?.message ?? e).slice(0, 60)}; `;
        }
        try {
          await w.WWebJS?.getChat?.(id);
          return `waVersion=${version}; ${lookup}retry ok`;
        } catch (e) {
          const x = e as { name?: string; message?: string };
          return `waVersion=${version}; ${lookup}${x?.name}: ${String(x?.message ?? "").slice(0, 80)}`;
        }
      }) as never, groupId);
      return typeof result === "string" ? result.slice(0, 700) : "";
    } catch {
      return "";
    }
  }

  /**
   * Reads group participants straight from the in-memory chat record. The library's getChatById also loads
   * the chat's last message by `lastReceivedKey._serialized`, which fails on this WhatsApp Web version
   * (observed: IDB "No key specified"; the missing `_serialized` is a HYPOTHESIS). Returns null when this
   * path is unavailable (or the list is not loaded) so callers can fall back to the library. Only administrators
   * are converted and sent back; each entry holds the known id forms of one administrator.
   */
  private async fetchAdmins(groupId: string): Promise<string[][] | null> {
    const page = this.client.pupPage;
    if (!page) return null;
    try {
      const result = await page.evaluate((async (id: string) => {
        const w = window as unknown as { require: (n: string) => Record<string, unknown> };
        const req = (n: string) => w.require(n);
        const wid = (req("WAWebWidFactory") as { createWid: (s: string) => unknown }).createWid(id);
        const chat = (req("WAWebCollections") as { Chat: { get: (k: unknown) => Record<string, unknown> | undefined } }).Chat.get(wid);
        const md = chat?.groupMetadata as { participants?: { getModelsArray?: () => unknown[]; models?: unknown[] } } | undefined;
        if (!md) return null;
        const models = (md.participants?.getModelsArray?.() ?? md.participants?.models ?? []) as Array<Record<string, unknown>>;
        if (models.length === 0) return null;
        const admins = models.filter((p) => p.isAdmin === true || p.isSuperAdmin === true);
        let toPn: ((x: unknown) => unknown) | undefined;
        try {
          toPn = (req("WAWebLidMigrationUtils") as { toPn?: (x: unknown) => unknown }).toPn;
        } catch {
          toPn = undefined;
        }
        const text = (x: unknown): string | undefined => {
          if (x === null || x === undefined) return undefined;
          if (typeof x === "string") return x;
          const s = (x as { _serialized?: unknown })._serialized;
          if (typeof s === "string") return s;
          const t = typeof (x as { toString?: unknown }).toString === "function" ? String(x) : undefined;
          return t && t !== "[object Object]" ? t : undefined;
        };
        return admins.map((p) => {
          const ids: string[] = [];
          const a = text(p.id);
          if (a) ids.push(a);
          try {
            const b = text(toPn?.(p.id));
            if (b && !ids.includes(b)) ids.push(b);
          } catch {
            // optional alternate id form
          }
          return ids;
        });
      }) as never, groupId);
      return Array.isArray(result) ? (result as string[][]) : null;
    } catch {
      return null;
    }
  }

  /** Ids of the linked account itself (learned from its own group commands). */
  private readonly selfIds = new Set<string>();

  async isSenderAdmin(groupId: string, senderId: string): Promise<boolean> {
    if (this.selfIds.has(senderId)) return true;
    const direct = await this.fetchAdmins(groupId);
    if (direct) return direct.some((ids) => ids.includes(senderId));
    const chat = await this.getGroupChat(groupId);
    if (!chat.isGroup || !chat.participants) throw new Error("group participant list unavailable");
    const p = chat.participants.find((x) => x.id._serialized === senderId);
    return p !== undefined && (p.isAdmin === true || p.isSuperAdmin === true);
  }

  async listGroupAdmins(groupId: string): Promise<string[]> {
    const direct = await this.fetchAdmins(groupId);
    if (direct) {
      // One id per admin; prefer the phone-number form (@c.us) for direct messages.
      return direct.filter((ids) => ids.length > 0).map((ids) => ids.find((i) => i.endsWith("@c.us")) ?? ids[0]!);
    }
    const chat = await this.getGroupChat(groupId);
    if (!chat.isGroup || !chat.participants) throw new Error("group participant list unavailable");
    return chat.participants.filter((p) => p.isAdmin === true || p.isSuperAdmin === true).map((p) => p.id._serialized);
  }

  /**
   * "Confirmed" only if the message can be re-read afterwards and is gone/revoked.
   * The call resolving is NOT treated as proof (ASSUMPTION: revoked messages read back as type "revoked").
   */
  async deleteMessageForEveryone(ref: MessageRef): Promise<DeletionResult> {
    const getById = this.client.getMessageById?.bind(this.client);
    if (!getById) return { status: "failed", reason: "deletion cannot be verified (getMessageById unavailable)" };
    if (typeof ref.messageId !== "string" || ref.messageId.length === 0) {
      return { status: "failed", reason: `invalid message id (type ${typeof ref.messageId})` };
    }
    await this.ensureIdShim();
    let message: WwebjsMessage | null | undefined;
    let lookupErr: unknown;
    try {
      message = await getById(ref.messageId);
    } catch (err) {
      lookupErr = err;
    }

    if (!message && !this.client.pupPage) {
      return lookupErr
        ? { status: "failed", reason: `message lookup failed: ${lookupErr instanceof Error ? lookupErr.message : String(lookupErr)}` }
        : { status: "failed", reason: "message not found" };
    }

    if (message) {
      // `Message.prototype.delete` passes `this.id._serialized` from Node.js into `pupPage.evaluate`.
      // Ensure it is populated even when WhatsApp Web serialized `msg.id` without own `_serialized`.
      if (message.id && typeof message.id === "object" && !message.id._serialized) {
        message.id._serialized = ref.messageId;
      }
      try {
        await message.delete(true);
      } catch (err) {
        const steps = await this.deleteDiagnostics(ref.messageId);
        const fallback = await this.revokeWithExplicitType(ref.messageId, ref.groupId);
        if (!fallback.startsWith("ok")) {
          return {
            status: "failed",
            reason: `delete call failed: ${describeError(err)}${steps ? ` | page: ${steps}` : ""} | fallback: ${fallback}`,
          };
        }
        process.stderr.write(`${JSON.stringify({ level: "info", msg: "delete fallback used", variant: fallback })}\n`);
      }
    } else {
      // Direct in-page revoke when `getMessageById` missed due to @lid/@c.us serialized key mismatch.
      const fallback = await this.revokeWithExplicitType(ref.messageId, ref.groupId);
      if (!fallback.startsWith("ok")) {
        const detail = lookupErr ? `lookup: ${describeError(lookupErr)} | ` : "";
        return { status: "failed", reason: `${detail}message not found (${fallback})` };
      }
      process.stderr.write(`${JSON.stringify({ level: "info", msg: "delete fallback used", variant: fallback })}\n`);
    }

    try {
      // Revocation completes after the server acknowledges it, so the read-back is polled for a few seconds.
      // "confirmed" still requires the message to read back as gone/revoked.
      const attempts = this.verifyAttempts;
      for (let i = 0; i < attempts; i++) {
        let confirmed = false;
        try {
          const after = await getById(ref.messageId);
          if (!after || after.type === "revoked") confirmed = true;
        } catch {
          // fall back to direct in-page check below
        }
        if (!confirmed && this.client.pupPage) {
          const pageGone = await this.isRevokedOrGoneInPage(ref.messageId, ref.groupId);
          if (pageGone === true) confirmed = true;
        }
        if (confirmed) return { status: "confirmed" };
        if (i < attempts - 1) await new Promise((r) => setTimeout(r, this.verifyDelayMs));
      }
      return { status: "failed", reason: `message still present after delete call (checked ${attempts}x)` };
    } catch (err) {
      return { status: "failed", reason: `verification failed: ${err instanceof Error ? err.message : String(err)}` };
    }
  }

  async sendGroupMessage(groupId: string, text: string): Promise<void> {
    await this.client.sendMessage(groupId, text);
  }

  async sendDirectMessage(userId: string, text: string): Promise<void> {
    await this.client.sendMessage(userId, text);
  }
}

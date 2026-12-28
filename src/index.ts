// Entry point. Importing this module has NO side effects (tests import it); the bot only starts when the
// file is executed directly (see the bottom of the file).
import { mkdirSync } from "node:fs";
import { createRequire } from "node:module";
import { dirname } from "node:path";
import { pathToFileURL } from "node:url";
import { needsMessageDetails } from "./admin/message-router.js";
import { buildApp, type App, type AppDeps } from "./app.js";
import { ConfigError, loadConfig, type AppConfig } from "./config/environment.js";
import { startControlPanel, type RunningControlPanel } from "./panel/control-panel.js";
import { WwebjsAdapter, type WwebjsLoader } from "./whatsapp/wwebjs-adapter.js";

export const APP_NAME = "school-whatsapp-security-bot";

export interface StartOptions {
  env?: Record<string, string | undefined>;
  /** Replaces the whatsapp-web.js loader (tests). */
  loader?: WwebjsLoader;
  /** Receives the first-login QR payload. Default: stderr only (never the structured log). */
  onQr?: (qr: string) => void;
  /** Overrides config.PANEL_ENABLED (tests). */
  panel?: boolean;
  /** Passed to buildApp (tests). */
  appDeps?: Omit<AppDeps, "adapter">;
}

export interface RunningBot {
  app: App;
  config: AppConfig;
  panelUrl?: string;
  stop(): Promise<void>;
}

const defaultOnQr = (qr: string): void => {
  // Render the QR in the terminal when qrcode-terminal is available; otherwise fall back to the raw payload.
  // Output goes to stderr only, never the structured log.
  try {
    const nodeRequire = createRequire(import.meta.url);
    const qrcode = nodeRequire("qrcode-terminal") as {
      generate(text: string, opts: { small: boolean }, cb: (rendered: string) => void): void;
    };
    qrcode.generate(qr, { small: true }, (rendered) => {
      process.stderr.write(
        "\n[QR] WhatsApp giris QR kodunu okutun (WhatsApp > Bagli Cihazlar > Cihaz Bagla — kimseyle paylasmayin):\n" +
          `${rendered}\n`,
      );
    });
    return;
  } catch {
    // fall through to the raw payload
  }
  process.stderr.write(
    "Scan this WhatsApp login QR payload with a QR renderer (do not share or log it):\n" + `${qr}\n`,
  );
};

/**
 * Loads config, creates the adapter, wires the app + optional local control panel, and connects.
 * Throws ConfigError for bad configuration and Error when the WhatsApp library cannot be loaded.
 */
export async function start(options: StartOptions = {}): Promise<RunningBot> {
  const config = loadConfig(options.env ?? process.env);

  const adapter = await WwebjsAdapter.create({
    ...(options.loader ? { loader: options.loader } : {}),
    sessionPath: config.WHATSAPP_SESSION_PATH,
    ...(config.CHROME_EXECUTABLE_PATH ? { executablePath: config.CHROME_EXECUTABLE_PATH } : {}),
    ...(config.CHROME_NO_SANDBOX ? { noSandbox: true } : {}),
    onQr: options.onQr ?? defaultOnQr,
    needsDetails: needsMessageDetails,
    debug: config.LOG_LEVEL === "debug",
  });

  if (config.DATABASE_PATH !== ":memory:") {
    mkdirSync(dirname(config.DATABASE_PATH), { recursive: true });
  }
  const app = buildApp(config, { ...options.appDeps, adapter });

  let panel: RunningControlPanel | undefined;
  const panelEnabled = options.panel ?? config.PANEL_ENABLED;
  if (panelEnabled) {
    try {
      panel = await startControlPanel({
        port: config.PANEL_PORT,
        getSessionStatus: () => adapter.getSessionStatus(),
        getStats: () => ({
          groups: app.repositories.groups.count(),
          securityEvents: app.repositories.events.countAll(),
          trustedDomains: app.repositories.trustedDomains.list().length,
          memberAllowedDomains: app.repositories.memberAllowedDomains.list().length,
        }),
        onWipeUserData: async ({ clearDatabase, clearDomainLists }) => {
          const sessionReset = await adapter.resetSession({ restart: true });
          const databaseReport = clearDatabase ? app.wipeUserData({ clearDomainLists }) : undefined;
          return {
            sessionReset,
            ...(databaseReport ? { databaseReport } : {}),
          };
        },
        onClearEvents: async () => {
          const eventsRemoved = app.repositories.events.deleteAll();
          const cacheRemoved = app.repositories.cache.deleteAll();
          app.repositories.audit.record("events_cleared", "all_groups", "local-panel");
          return { eventsRemoved, cacheRemoved };
        },
        logger: app.logger,
      });
      app.logger.info("local control panel listening", { host: panel.host, port: panel.port });
      if (options.loader === undefined) {
        process.stderr.write(
          `\n=== Yerel Kontrol Paneli: ${panel.url} ===\n` +
            "Kayitli kisinin verilerini silmek ve yeni QR olusturmak icin bu adresi kullanabilirsiniz.\n\n",
        );
      }
    } catch (err) {
      app.logger.warn("local control panel could not be started; continuing without panel", { error: err });
    }
  }

  try {
    await adapter.start();
  } catch (err) {
    await panel?.stop();
    app.stop();
    throw err;
  }
  app.logger.info("bot started", { app: APP_NAME, ...(panel ? { panelPort: panel.port } : {}) });

  let stopped = false;
  return {
    app,
    config,
    ...(panel ? { panelUrl: panel.url } : {}),
    async stop() {
      if (stopped) return;
      stopped = true;
      await panel?.stop();
      app.stop();
      try {
        await adapter.stop();
      } catch (err) {
        app.logger.warn("adapter stop failed", { error: err });
      }
    },
  };
}

const TRANSIENT_PUPPETEER_REJECTION =
  /EBUSY: resource busy or locked|EPERM: operation not permitted|Execution context was destroyed|Target closed|Session closed|Protocol error|Navigation failed because browser has disconnected/i;

/** Process-level runner: prints panel URL and short errors (no stack, no secrets), handles SIGINT/SIGTERM. */
export async function main(): Promise<void> {
  // whatsapp-web.js attaches unawaited async page listeners (`framenavigated`) that can reject during
  // logout or browser teardown on Windows (e.g. EBUSY on `session/lockfile`). Keep transient teardown
  // rejections from crashing the bot process.
  const onUnhandledRejection = (reason: unknown): void => {
    const text = reason instanceof Error ? `${reason.name}: ${reason.message}` : String(reason);
    if (TRANSIENT_PUPPETEER_REJECTION.test(text)) {
      process.stderr.write(
        `${JSON.stringify({ level: "warn", msg: "ignored transient browser teardown rejection", detail: text.slice(0, 160) })}\n`,
      );
      return;
    }
    process.stderr.write(`Unhandled error: ${text.split("\n")[0]}\n`);
    process.exitCode = 1;
  };
  process.on("unhandledRejection", onUnhandledRejection);

  let bot: RunningBot;
  try {
    bot = await start();
  } catch (err) {
    process.off("unhandledRejection", onUnhandledRejection);
    const message =
      err instanceof ConfigError
        ? err.message
        : `Startup failed: ${err instanceof Error ? err.message.split("\n")[0] : String(err)}`;
    process.stderr.write(`${message}\n`);
    process.exitCode = 1;
    return;
  }
  const shutdown = (): void => {
    process.off("unhandledRejection", onUnhandledRejection);
    void bot.stop().finally(() => process.exit(0));
  };
  process.once("SIGINT", shutdown);
  process.once("SIGTERM", shutdown);
}

const entry = process.argv[1];
if (entry !== undefined && import.meta.url === pathToFileURL(entry).href) {
  void main();
}

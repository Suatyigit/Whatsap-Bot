// Builds the provider list from configuration. Keys come only from AppConfig (environment).
// Missing keys mean the provider is simply absent; the engine then has less evidence and strict
// mode never treats that as safe.
import type { AppConfig } from "../config/environment.js";
import { GoogleSafeBrowsingProvider } from "./google-safe-browsing.provider.js";
import type { FetchLike } from "./http-provider-utils.js";
import { LocalIntelligenceProvider } from "./local-intelligence.provider.js";
import type { SecurityProvider } from "./security-provider.interface.js";
import { VirusTotalProvider } from "./virustotal.provider.js";

export interface ProviderFactoryDeps {
  local: LocalIntelligenceProvider;
  fetch?: FetchLike;
}

export function buildProviders(
  config: Pick<
    AppConfig,
    "GOOGLE_SAFE_BROWSING_API_KEY" | "VIRUSTOTAL_ENABLED" | "VIRUSTOTAL_API_KEY" | "PROVIDER_TIMEOUT_MS"
  >,
  deps: ProviderFactoryDeps,
): SecurityProvider[] {
  const providers: SecurityProvider[] = [deps.local];
  const common = {
    timeoutMs: config.PROVIDER_TIMEOUT_MS,
    ...(deps.fetch ? { fetch: deps.fetch } : {}),
  };
  if (config.GOOGLE_SAFE_BROWSING_API_KEY) {
    providers.push(new GoogleSafeBrowsingProvider({ apiKey: config.GOOGLE_SAFE_BROWSING_API_KEY, ...common }));
  }
  // VirusTotal is opt-in: enabled only when the flag is true AND a key exists.
  if (config.VIRUSTOTAL_ENABLED && config.VIRUSTOTAL_API_KEY) {
    providers.push(new VirusTotalProvider({ apiKey: config.VIRUSTOTAL_API_KEY, ...common }));
  }
  return providers;
}

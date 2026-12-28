// Mock security providers for tests. No network access; no real URLs are ever checked.
import type { ThreatLevel } from "../../src/config/security-policy.js";
import {
  errorResult,
  type Confidence,
  type SecurityProvider,
  type SecurityResult,
  type ThreatCategory,
} from "../../src/providers/security-provider.interface.js";

export interface MockProviderOptions {
  name: string;
  classification?: ThreatLevel;
  category?: ThreatCategory;
  confidence?: Confidence;
  /** Result timestamp; defaults to the real current time. */
  timestamp?: Date;
  delayMs?: number;
  /** checkUrl rejects with this error. */
  throws?: Error;
  /** checkUrl returns a promise that never settles (simulates a hung connection). */
  hang?: boolean;
  /** checkUrl resolves with this exact value (to simulate a buggy provider). */
  rawResult?: unknown;
  cacheable?: boolean;
  /** Returns an errored result with this code instead of a classification. */
  errorCode?: "timeout" | "unavailable" | "rate_limited" | "invalid_response" | "unknown";
}

export class MockProvider implements SecurityProvider {
  readonly name: string;
  readonly cacheable: boolean | undefined;
  readonly calls: string[] = [];

  constructor(private readonly opts: MockProviderOptions) {
    this.name = opts.name;
    this.cacheable = opts.cacheable;
  }

  async checkUrl(url: string): Promise<SecurityResult> {
    this.calls.push(url);
    if (this.opts.hang) return new Promise<SecurityResult>(() => undefined);
    if (this.opts.delayMs) await new Promise((r) => setTimeout(r, this.opts.delayMs));
    if (this.opts.throws) throw this.opts.throws;
    if (this.opts.rawResult !== undefined) return this.opts.rawResult as SecurityResult;
    const timestamp = this.opts.timestamp ?? new Date();
    if (this.opts.errorCode) return errorResult(this.name, this.opts.errorCode, "mock error", timestamp);
    const classification = this.opts.classification ?? "unknown";
    return {
      provider: this.name,
      classification,
      category: this.opts.category ?? (classification === "safe" ? "none" : "other"),
      confidence: this.opts.confidence ?? "high",
      timestamp,
    };
  }
}

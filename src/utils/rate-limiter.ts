// Sliding-window client-side rate limiter for external API calls.
// tryAcquire() never waits: a provider that is out of budget reports "rate_limited" instead,
// which the classifier treats as missing evidence (never as safe).
export class RateLimiter {
  private readonly stamps: number[] = [];

  constructor(
    private readonly maxRequests: number,
    private readonly windowMs: number,
    private readonly now: () => number = () => Date.now(),
  ) {
    if (!Number.isInteger(maxRequests) || maxRequests < 1) throw new RangeError("maxRequests must be >= 1");
    if (!Number.isFinite(windowMs) || windowMs <= 0) throw new RangeError("windowMs must be > 0");
  }

  tryAcquire(): boolean {
    const t = this.now();
    while (this.stamps.length > 0 && t - this.stamps[0]! >= this.windowMs) this.stamps.shift();
    if (this.stamps.length >= this.maxRequests) return false;
    this.stamps.push(t);
    return true;
  }
}

'use strict';

const { renderError } = require('./helpers');

const PRUNE_INTERVAL_MS = 60 * 1000;
const MINUTE_MS = 60 * 1000;

// Fixed-window in-memory counter. Counters are kept per key (IP address, username, user id ...).
class RateLimiter {
  constructor({ windowMs, max, maxKeys = 100000 }) {
    this.windowMs = windowMs;
    this.max = max;
    this.maxKeys = maxKeys;
    this.entries = new Map();
    this.timer = setInterval(() => this.prune(Date.now()), PRUNE_INTERVAL_MS);
    this.timer.unref();
  }

  current(key, now = Date.now()) {
    const entry = this.entries.get(key);
    if (!entry) return null;
    if (entry.resetAt <= now) {
      this.entries.delete(key);
      return null;
    }
    return entry;
  }

  // True when the key has already used up its allowance for the current window.
  isLimited(key) {
    const entry = this.current(key);
    return Boolean(entry && entry.count >= this.max);
  }

  // Records one hit and returns true if this hit exceeds the allowance.
  hit(key) {
    const now = Date.now();
    let entry = this.current(key, now);
    if (!entry) {
      if (this.entries.size >= this.maxKeys) this.makeRoom(now);
      entry = { count: 0, resetAt: now + this.windowMs };
      this.entries.set(key, entry);
    }
    entry.count += 1;
    return entry.count > this.max;
  }

  retryAfterSeconds(key) {
    const entry = this.current(key);
    return entry ? Math.max(1, Math.ceil((entry.resetAt - Date.now()) / 1000)) : 0;
  }

  reset(key) {
    this.entries.delete(key);
  }

  prune(now) {
    for (const [key, entry] of this.entries) {
      if (entry.resetAt <= now) this.entries.delete(key);
    }
  }

  // Keeps memory bounded: drop expired entries first, then the oldest ones.
  makeRoom(now) {
    this.prune(now);
    while (this.entries.size >= this.maxKeys) {
      const oldest = this.entries.keys().next().value;
      this.entries.delete(oldest);
    }
  }
}

function expandIpv6(address) {
  const [head, tail] = address.split('::');
  const headParts = head ? head.split(':') : [];
  if (tail === undefined) return headParts;
  const tailParts = tail ? tail.split(':') : [];
  const missing = Math.max(0, 8 - headParts.length - tailParts.length);
  return [...headParts, ...new Array(missing).fill('0'), ...tailParts];
}

// Rate-limit key for the client address. IPv6 clients are grouped by /64, because a single
// customer usually controls a whole /64 and could otherwise rotate addresses freely.
function clientKey(req) {
  let ip = String(req.ip || (req.socket && req.socket.remoteAddress) || 'unknown');
  ip = ip.split('%')[0];
  if (/^::ffff:\d+\.\d+\.\d+\.\d+$/i.test(ip)) return ip.slice(7);
  if (!ip.includes(':')) return ip;
  const groups = expandIpv6(ip.toLowerCase())
    .slice(0, 4)
    .map((group) => group.replace(/^0+(?=.)/, ''));
  return `${groups.join(':')}::/64`;
}

// Express middleware that counts every request and answers 429 once the allowance is used up.
function limitRequests(limiter, keyFn, message) {
  return (req, res, next) => {
    const key = keyFn(req);
    if (limiter.hit(key)) {
      res.set('Retry-After', String(limiter.retryAfterSeconds(key)));
      return renderError(res, 429, message);
    }
    return next();
  };
}

const limiters = {
  // Backstop against floods of requests from a single client (generous for shared campus NAT).
  global: new RateLimiter({ windowMs: MINUTE_MS, max: 1200 }),
  // Failed logins per client address and per username.
  loginByIp: new RateLimiter({ windowMs: 15 * MINUTE_MS, max: 50 }),
  loginByUser: new RateLimiter({ windowMs: 15 * MINUTE_MS, max: 10 }),
  // Account registrations per client address.
  registration: new RateLimiter({ windowMs: 60 * MINUTE_MS, max: 20 }),
  // Wrong "current password" attempts per logged-in user.
  passwordChange: new RateLimiter({ windowMs: 15 * MINUTE_MS, max: 10 }),
  // File uploads per logged-in user.
  uploads: new RateLimiter({ windowMs: 60 * MINUTE_MS, max: 60 }),
};

module.exports = { RateLimiter, clientKey, limitRequests, limiters };

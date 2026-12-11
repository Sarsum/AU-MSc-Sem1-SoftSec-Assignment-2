const MAX_TRACKED_KEYS = 10000;

function getClientIp(req) {
  return req.ip || (req.socket && req.socket.remoteAddress) || 'unknown';
}

function pruneExpiredEntries(store, now) {
  for (const [key, entry] of store.entries()) {
    if (entry.resetAt <= now && (!entry.blockedUntil || entry.blockedUntil <= now)) {
      store.delete(key);
    }
  }
  while (store.size >= MAX_TRACKED_KEYS) {
    const oldestKey = store.keys().next().value;
    if (oldestKey === undefined) break;
    store.delete(oldestKey);
  }
}

function createRateLimiter({
  windowMs = 15 * 60 * 1000,
  max = 30,
  keyGenerator = (req) => getClientIp(req),
  message = 'Too many requests. Please wait a few minutes and try again.',
  renderError = true
} = {}) {
  const hits = new Map();
  const cleanupTimer = setInterval(() => {
    pruneExpiredEntries(hits, Date.now());
  }, Math.min(windowMs, 5 * 60 * 1000));
  if (typeof cleanupTimer.unref === 'function') {
    cleanupTimer.unref();
  }

  return (req, res, next) => {
    const now = Date.now();
    const key = String(keyGenerator(req));
    let entry = hits.get(key);

    if (!entry || entry.resetAt <= now) {
      if (hits.size >= MAX_TRACKED_KEYS) {
        pruneExpiredEntries(hits, now);
      }
      entry = { count: 0, resetAt: now + windowMs };
    }

    entry.count += 1;
    hits.set(key, entry);

    if (entry.count > max) {
      const retryAfterSec = Math.max(1, Math.ceil((entry.resetAt - now) / 1000));
      res.setHeader('Retry-After', String(retryAfterSec));
      if (renderError) {
        return res.status(429).render('error', {
          title: 'Too Many Requests',
          statusCode: 429,
          message
        });
      }
      return res.status(429).send(message);
    }

    return next();
  };
}

function createLoginBruteForceLimiter({
  windowMs = 15 * 60 * 1000,
  maxPerAccount = 5,
  maxPerIp = 25,
  blockMs = 15 * 60 * 1000
} = {}) {
  const accountFailures = new Map();
  const ipFailures = new Map();

  const cleanupTimer = setInterval(() => {
    const now = Date.now();
    pruneExpiredEntries(accountFailures, now);
    pruneExpiredEntries(ipFailures, now);
  }, 5 * 60 * 1000);
  if (typeof cleanupTimer.unref === 'function') {
    cleanupTimer.unref();
  }

  function getKeys(req, username) {
    const ip = getClientIp(req);
    const cleanUser = typeof username === 'string' ? username.trim().toLowerCase() : '';
    return {
      ipKey: `ip:${ip}`,
      accountKey: cleanUser ? `acct:${ip}:${cleanUser}` : null
    };
  }

  function isEntryBlocked(store, key, now) {
    if (!key) return null;
    const entry = store.get(key);
    if (!entry) return null;
    if (entry.blockedUntil && entry.blockedUntil > now) {
      return entry.blockedUntil - now;
    }
    if (entry.resetAt <= now) {
      store.delete(key);
    }
    return null;
  }

  function incrementStore(store, key, limit, now) {
    if (!key) return;
    let entry = store.get(key);
    if (!entry || (entry.resetAt <= now && (!entry.blockedUntil || entry.blockedUntil <= now))) {
      if (store.size >= MAX_TRACKED_KEYS) {
        pruneExpiredEntries(store, now);
      }
      entry = { count: 0, resetAt: now + windowMs, blockedUntil: 0 };
    }
    entry.count += 1;
    if (entry.count >= limit) {
      entry.blockedUntil = now + blockMs;
    }
    store.set(key, entry);
  }

  return {
    check(req, username) {
      const now = Date.now();
      const { ipKey, accountKey } = getKeys(req, username);
      const ipRemaining = isEntryBlocked(ipFailures, ipKey, now);
      const acctRemaining = isEntryBlocked(accountFailures, accountKey, now);
      const remainingMs = Math.max(ipRemaining || 0, acctRemaining || 0);
      return {
        blocked: remainingMs > 0,
        retryAfterSec: remainingMs > 0 ? Math.max(1, Math.ceil(remainingMs / 1000)) : 0
      };
    },
    recordFailure(req, username) {
      const now = Date.now();
      const { ipKey, accountKey } = getKeys(req, username);
      incrementStore(ipFailures, ipKey, maxPerIp, now);
      incrementStore(accountFailures, accountKey, maxPerAccount, now);
    },
    resetSuccess(req, username) {
      const { accountKey } = getKeys(req, username);
      if (accountKey) {
        accountFailures.delete(accountKey);
      }
    }
  };
}

module.exports = {
  getClientIp,
  createRateLimiter,
  createLoginBruteForceLimiter
};

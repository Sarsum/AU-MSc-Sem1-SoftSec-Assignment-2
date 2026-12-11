'use strict';

const { randomBytes, scrypt, timingSafeEqual } = require('node:crypto');
const { promisify } = require('node:util');

const deriveKey = promisify(scrypt);
const scryptOptions = { N: 2 ** 16, r: 8, p: 2, maxmem: 72 * 1024 * 1024 };
const dummySalt = randomBytes(16);
const keyLength = 64;

async function hashPassword(password) {
  const salt = randomBytes(16);
  const key = await deriveKey(password, salt, keyLength, scryptOptions);
  return 'scrypt-v2:' + salt.toString('hex') + ':' + key.toString('hex');
}

async function verifyPassword(password, storedHash) {
  const match = /^(scrypt-v2:)?([a-f0-9]{32}):([a-f0-9]{128})$/.exec(storedHash ?? '');
  const upgraded = match?.[1] !== undefined;
  const salt = match ? Buffer.from(match[2], 'hex') : dummySalt;
  const candidate = await deriveKey(password, salt, keyLength, scryptOptions);
  if (!match) return { valid: false };

  const expected = Buffer.from(match[3], 'hex');
  if (upgraded) return { valid: timingSafeEqual(candidate, expected) };

  const legacyCandidate = await deriveKey(password, salt, keyLength);
  if (!timingSafeEqual(legacyCandidate, expected)) return { valid: false };
  return { valid: true, replacement: 'scrypt-v2:' + salt.toString('hex') + ':' + candidate.toString('hex') };
}

const windowMs = 15 * 60 * 1000;
const maxTrackedKeys = 4096;

function createAttemptLimiter() {
  const attempts = new Map();
  let nextSweep = 0;

  return function reserve(keys) {
    const now = Date.now();
    if (now >= nextSweep) {
      for (const [key, entry] of attempts) {
        if (entry.expiresAt <= now) attempts.delete(key);
      }
      nextSweep = now + 60_000;
    }

    const entries = [];
    for (const [key, limit] of keys) {
      let entry = attempts.get(key);
      if (entry && entry.expiresAt <= now) {
        attempts.delete(key);
        entry = undefined;
      }
      if (entry?.count >= limit) {
        return { retryAfter: Math.ceil((entry.expiresAt - now) / 1000) };
      }
      entries.push([key, entry ?? { count: 0, expiresAt: now + windowMs }]);
    }
    const newKeys = entries.filter(([key]) => !attempts.has(key)).length;
    if (newKeys && attempts.size + newKeys > maxTrackedKeys) return { retryAfter: 60 };

    for (const [key, entry] of entries) {
      entry.count++;
      attempts.set(key, entry);
    }
    return {
      complete() {
        for (const [key, entry] of entries) {
          if (attempts.get(key) === entry && --entry.count === 0) attempts.delete(key);
        }
      }
    };
  };
}

module.exports = { createAttemptLimiter, hashPassword, verifyPassword };

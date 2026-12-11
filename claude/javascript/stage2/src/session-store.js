'use strict';

const session = require('express-session');

const ONE_DAY_MS = 24 * 60 * 60 * 1000;
const CLEANUP_INTERVAL_MS = 15 * 60 * 1000;

function done(cb, err, value) {
  if (typeof cb === 'function') cb(err, value);
}

function userIdOf(sess) {
  return sess && Number.isInteger(sess.userId) ? sess.userId : null;
}

// Deletes every session of a user except (optionally) one, e.g. after a password change.
function destroyUserSessions(db, userId, exceptSid) {
  if (exceptSid) {
    db.prepare('DELETE FROM sessions WHERE user_id = ? AND sid <> ?').run(userId, exceptSid);
  } else {
    db.prepare('DELETE FROM sessions WHERE user_id = ?').run(userId);
  }
}

// Persists sessions in the SQLite database so users stay logged in across restarts.
class SqliteSessionStore extends session.Store {
  constructor(db) {
    super();
    this.db = db;
    this.cleanupTimer = setInterval(() => this.removeExpired(), CLEANUP_INTERVAL_MS);
    this.cleanupTimer.unref();
    this.removeExpired();
  }

  static expiryOf(sess) {
    const expires = sess && sess.cookie && sess.cookie.expires;
    const time = expires ? new Date(expires).getTime() : NaN;
    return Number.isFinite(time) ? time : Date.now() + ONE_DAY_MS;
  }

  removeExpired() {
    try {
      this.db.prepare('DELETE FROM sessions WHERE expires_at <= ?').run(Date.now());
    } catch (err) {
      console.error('Failed to remove expired sessions:', err);
    }
  }

  get(sid, cb) {
    try {
      const row = this.db.prepare('SELECT data, expires_at FROM sessions WHERE sid = ?').get(sid);
      if (!row) return done(cb, null, null);
      if (row.expires_at <= Date.now()) {
        this.db.prepare('DELETE FROM sessions WHERE sid = ?').run(sid);
        return done(cb, null, null);
      }
      let data;
      try {
        data = JSON.parse(row.data);
      } catch {
        // A corrupt session is discarded instead of breaking every request that carries its cookie.
        this.db.prepare('DELETE FROM sessions WHERE sid = ?').run(sid);
        return done(cb, null, null);
      }
      return done(cb, null, data);
    } catch (err) {
      return done(cb, err);
    }
  }

  set(sid, sess, cb) {
    try {
      this.db
        .prepare(
          `INSERT INTO sessions (sid, data, expires_at, user_id) VALUES (?, ?, ?, ?)
           ON CONFLICT(sid) DO UPDATE SET data = excluded.data, expires_at = excluded.expires_at,
                                          user_id = excluded.user_id`
        )
        .run(sid, JSON.stringify(sess), SqliteSessionStore.expiryOf(sess), userIdOf(sess));
      return done(cb, null);
    } catch (err) {
      return done(cb, err);
    }
  }

  touch(sid, sess, cb) {
    try {
      this.db
        .prepare('UPDATE sessions SET expires_at = ? WHERE sid = ?')
        .run(SqliteSessionStore.expiryOf(sess), sid);
      return done(cb, null);
    } catch (err) {
      return done(cb, err);
    }
  }

  destroy(sid, cb) {
    try {
      this.db.prepare('DELETE FROM sessions WHERE sid = ?').run(sid);
      return done(cb, null);
    } catch (err) {
      return done(cb, err);
    }
  }
}

module.exports = { SqliteSessionStore, destroyUserSessions };

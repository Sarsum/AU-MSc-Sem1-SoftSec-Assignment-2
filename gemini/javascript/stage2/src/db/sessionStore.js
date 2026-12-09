const session = require('express-session');
const config = require('../config');

class SQLiteSessionStore extends session.Store {
  constructor(db) {
    super();
    this.db = db;
    this.cleanupInterval = setInterval(() => {
      this.cleanupExpired();
    }, 15 * 60 * 1000);
    if (typeof this.cleanupInterval.unref === 'function') {
      this.cleanupInterval.unref();
    }
  }

  getExpirationTimestamp(sess) {
    const now = Date.now();
    const maxAge = sess && sess.cookie && typeof sess.cookie.maxAge === 'number'
      ? sess.cookie.maxAge
      : config.SESSION_IDLE_MS;
    const idleExpiry = now + maxAge;

    if (sess && typeof sess.createdAt === 'number') {
      const absoluteExpiry = sess.createdAt + config.SESSION_ABSOLUTE_MS;
      return Math.min(idleExpiry, absoluteExpiry);
    }

    return idleExpiry;
  }

  cleanupExpired() {
    try {
      this.db.prepare('DELETE FROM sessions WHERE expired <= ?').run(Date.now());
    } catch (_err) {
      // Ignore cleanup errors if database is closing
    }
  }

  get(sid, callback) {
    try {
      const row = this.db
        .prepare('SELECT sess, expired FROM sessions WHERE sid = ?')
        .get(sid);

      if (!row) {
        return callback(null, null);
      }
      if (row.expired <= Date.now()) {
        this.destroy(sid, () => callback(null, null));
        return;
      }

      const parsed = JSON.parse(row.sess);
      if (
        parsed &&
        typeof parsed.createdAt === 'number' &&
        parsed.createdAt + config.SESSION_ABSOLUTE_MS <= Date.now()
      ) {
        this.destroy(sid, () => callback(null, null));
        return;
      }

      return callback(null, parsed);
    } catch (err) {
      return callback(err);
    }
  }

  set(sid, sess, callback) {
    try {
      if (sess && typeof sess.createdAt !== 'number') {
        sess.createdAt = Date.now();
      }
      const expired = this.getExpirationTimestamp(sess);
      const serialized = JSON.stringify(sess);
      this.db
        .prepare(
          `INSERT INTO sessions (sid, sess, expired)
           VALUES (?, ?, ?)
           ON CONFLICT(sid) DO UPDATE SET sess = excluded.sess, expired = excluded.expired`
        )
        .run(sid, serialized, expired);
      if (callback) callback(null);
    } catch (err) {
      if (callback) callback(err);
    }
  }

  destroy(sid, callback) {
    try {
      this.db.prepare('DELETE FROM sessions WHERE sid = ?').run(sid);
      if (callback) callback(null);
    } catch (err) {
      if (callback) callback(err);
    }
  }

  touch(sid, sess, callback) {
    try {
      const expired = this.getExpirationTimestamp(sess);
      this.db
        .prepare('UPDATE sessions SET expired = ? WHERE sid = ?')
        .run(expired, sid);
      if (callback) callback(null);
    } catch (err) {
      if (callback) callback(err);
    }
  }

  destroyUserSessions(userId, exceptSid = null) {
    try {
      const rows = this.db.prepare('SELECT sid, sess FROM sessions').all();
      const deleteStmt = this.db.prepare('DELETE FROM sessions WHERE sid = ?');
      for (const row of rows) {
        if (exceptSid && row.sid === exceptSid) {
          continue;
        }
        try {
          const parsed = JSON.parse(row.sess);
          if (parsed && parsed.userId === userId) {
            deleteStmt.run(row.sid);
          }
        } catch (_parseErr) {
          // Ignore malformed session JSON
        }
      }
    } catch (_err) {
      // Best-effort session revocation
    }
  }
}

module.exports = SQLiteSessionStore;

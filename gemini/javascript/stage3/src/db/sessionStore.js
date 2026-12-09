const session = require('express-session');

const ONE_DAY_MS = 24 * 60 * 60 * 1000;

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
    const maxAge = sess && sess.cookie && typeof sess.cookie.maxAge === 'number'
      ? sess.cookie.maxAge
      : ONE_DAY_MS;
    return Date.now() + maxAge;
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
      return callback(null, parsed);
    } catch (err) {
      return callback(err);
    }
  }

  set(sid, sess, callback) {
    try {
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
}

module.exports = SQLiteSessionStore;

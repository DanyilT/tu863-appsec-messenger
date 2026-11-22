const fs = require('fs');
const path = require('path');
const Database = require('better-sqlite3');
const config = require('../config');

if (config.dbPath !== ':memory:') fs.mkdirSync(path.dirname(config.dbPath), { recursive: true });
const db = new Database(config.dbPath);
db.pragma('journal_mode = WAL');
db.pragma('foreign_keys = ON');

const MIGRATIONS = [
  { version: 1, file: 'schema.sql' },
  { version: 2, file: 'schema_v2.sql' }, // SEC-01
  { version: 3, file: 'schema_v3.sql' }, // SEC-02
  { version: 4, file: 'schema_v4.sql' }, // SEC-04
  { version: 5, file: 'schema_v5.sql' }, // SEC-05
];

function migrate() {
  db.exec('CREATE TABLE IF NOT EXISTS schema_migrations (version INTEGER PRIMARY KEY, applied_at INTEGER)');
  const done = new Set(db.prepare('SELECT version FROM schema_migrations').all().map((r) => r.version));
  for (const m of MIGRATIONS) {
    if (done.has(m.version)) continue;
    const sql = fs.readFileSync(path.join(__dirname, m.file), 'utf8');
    db.transaction(() => {
      db.exec(sql);
      db.prepare('INSERT INTO schema_migrations VALUES (?, ?)').run(m.version, Date.now());
    })();
  }
}
migrate();

db.migrate = migrate;
module.exports = db;

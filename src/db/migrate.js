const db = require('./index');
db.migrate();
console.log('Database schema is up to date.');

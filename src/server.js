const http = require('http');
const config = require('./config');
const { createApp, sessionMiddleware } = require('./app');
const sockets = require('./sockets');
const uploads = require('./lib/uploads');

// The secret signs the session cookie and the anonymous CSRF cookie: refuse a missing, placeholder or short one in production.
if (config.production && (!process.env.SESSION_SECRET || /change-me/i.test(config.sessionSecret) || config.sessionSecret.length < 32)) {
  console.error('Set SESSION_SECRET to a random value of at least 32 characters, e.g. SESSION_SECRET=$(openssl rand -hex 32)');
  process.exit(1);
}
const app = createApp();
const server = http.createServer(app);
sockets.init(server, sessionMiddleware);
server.on('error', (err) => {
  if (err.code === 'EADDRINUSE') {
    console.error(`Port ${config.port} is already in use. Start on another port, e.g. PORT=${config.port + 1} npm start`);
    process.exit(1);
  }
  throw err;
});
uploads.startCleanup(); // SEC-05: remove orphaned uploads at start-up and hourly
server.listen(config.port, () => console.log(`Messenger running on http://localhost:${config.port}`));

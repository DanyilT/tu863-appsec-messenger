const http = require('http');
const config = require('./config');
const { createApp, sessionMiddleware } = require('./app');
const sockets = require('./sockets');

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
server.listen(config.port, () => console.log(`Messenger running on http://localhost:${config.port}`));

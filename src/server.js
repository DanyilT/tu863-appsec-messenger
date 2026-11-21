const http = require('http');
const config = require('./config');
const { createApp, sessionMiddleware } = require('./app');
const sockets = require('./sockets');

const app = createApp();
const server = http.createServer(app);
sockets.init(server, sessionMiddleware);
server.listen(config.port, () => console.log(`Messenger running on http://localhost:${config.port}`));

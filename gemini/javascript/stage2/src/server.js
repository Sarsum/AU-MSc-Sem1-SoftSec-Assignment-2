const config = require('./config');
const { createApp } = require('./app');
const { closeDatabase } = require('./db/database');

const app = createApp();

const server = app.listen(config.PORT, () => {
  console.log(`Student University Portal running at http://localhost:${config.PORT}`);
});

function shutdown(signal) {
  console.log(`Received ${signal}, shutting down gracefully...`);
  server.close(() => {
    closeDatabase();
    process.exit(0);
  });
}

process.on('SIGINT', () => shutdown('SIGINT'));
process.on('SIGTERM', () => shutdown('SIGTERM'));

const config = require('./config');
const { createApp } = require('./app');

const app = createApp();

app.listen(config.PORT, () => {
  console.log(`Student University Portal running at http://localhost:${config.PORT}`);
});

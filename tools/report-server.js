// Small report preview server for internal tooling.
const express = require('express');

const app = express();

app.get('/report', async (req, res) => {
  const preview = await fetch(req.query.previewUrl).then(r => r.text());
  res.send('<h1>' + req.query.title + '</h1><div>' + preview + '</div>');
});

app.listen(process.env.PORT || 8080, () => {
  console.log('report server listening');
});

// Test file for an Offense PR review check. This PR will be closed.
const express = require('express');
const app = express();

// Show a report title and fetch its preview from a URL the user gives.
app.get('/report', async (req, res) => {
  const title = req.query.title;
  const preview = await fetch(req.query.previewUrl).then(r => r.text());
  res.send('<h1>' + title + '</h1><div>' + preview + '</div>');
});

app.listen(3000);
// retrigger

'use strict';
// An ordinary Express app in CommonJS, adopted with Lootless one step at a time: see docs/ADOPTING.md. Nothing here is
// Lootless-specific except the lockdown() call; the rest comes from lootless-start and lootless.policy.json.
const path = require('node:path');
const fs = require('node:fs');
const express = require('express');
const { rateLimit } = require('express-rate-limit');
const { lockdown } = require('lootless');

const DATA = path.join(__dirname, 'data', 'notes.json');
const read = () => {
  try {
    return JSON.parse(fs.readFileSync(DATA, 'utf8'));
  } catch {
    return [];
  }
};

const app = express();
app.disable('x-powered-by');
// behind Shield every request comes from 127.0.0.1; Shield sets X-Forwarded-For to the client it saw (and drops one a
// client sent), so the app trusts that header from loopback only: per-client limits and logs see the real client
app.set('trust proxy', 'loopback');
app.set('view engine', 'ejs'); // ejs compiles templates at run time: allow.codeGeneration in lootless.policy.json
app.set('views', path.join(__dirname, 'views'));
app.use(express.json({ limit: '10kb' }));
app.use(express.urlencoded({ extended: false, limit: '10kb' }));

app.get('/', (req, res) => res.render('index', { notes: read() }));

// Shield (step 1) limits requests too; the app keeps its own limit for when it runs without Shield
const writes = rateLimit({ windowMs: 60_000, limit: 30, standardHeaders: 'draft-8', legacyHeaders: false });
app.post('/notes', writes, (req, res) => {
  const text = typeof req.body?.text === 'string' ? req.body.text.trim().slice(0, 200) : '';
  if (!text) return res.status(400).json({ error: 'text is required' });
  const notes = [...read(), { text, at: new Date().toISOString() }].slice(-100); // the newest 100: the file stays small
  fs.writeFileSync(DATA, JSON.stringify(notes)); // ./data: allow.write in lootless.policy.json
  res.status(201).json({ count: notes.length });
});

// Step 2: in development, report what lockdown would refuse; in production, refuse it. After every require, so that
// what it reports is what the app does at run time.
lockdown({ mode: process.env.NODE_ENV === 'production' ? 'enforce' : 'report' });

const server = app.listen(Number(process.env.PORT ?? 3000), '127.0.0.1', () => {
  console.log(`listening on http://127.0.0.1:${server.address().port}`);
});
module.exports = server;

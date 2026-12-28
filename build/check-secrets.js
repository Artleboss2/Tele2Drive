#!/usr/bin/env node
'use strict';

// Blocks secrets from entering the repository. Runs in CI and in the local
// pre-commit hook. It never prints the matched value.

const { execFileSync } = require('child_process');
const fs = require('fs');
const path = require('path');

const ROOT = path.resolve(__dirname, '..');
const BLOCKED_FILES = new Set(['flaws.md']);
const RULES = [
  { name: 'Telegram bot token', re: /\b\d{6,12}:[A-Za-z0-9_-]{30,}\b/g },
  { name: 'GitHub token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})\b/g },
  { name: 'Private key block', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g },
  { name: 'AWS access key', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/g },
];

function git(args) {
  return execFileSync('git', args, { cwd: ROOT, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 32 * 1024 * 1024 });
}

function zlist(args) {
  return git(args).split('\0').filter(Boolean);
}

function filesToScan() {
  const args = process.argv.slice(2);
  if (args[0] === '--file' && args[1]) return [path.resolve(args[1])];
  if (args[0] === '--staged') {
    return zlist(['diff', '--cached', '--name-only', '--diff-filter=ACM', '-z']).map((p) => path.join(ROOT, p));
  }
  return zlist(['ls-files', '-z']).map((p) => path.join(ROOT, p));
}

function forbiddenTrackedFiles() {
  const tracked = zlist(['ls-files', '-z']);
  const staged = zlist(['diff', '--cached', '--name-only', '--diff-filter=ACM', '-z']);
  return [...new Set([...tracked, ...staged])].filter((p) => BLOCKED_FILES.has(p.toLowerCase()));
}

function scan(file) {
  const rel = path.relative(ROOT, file).split(path.sep).join('/');
  let stat;
  try { stat = fs.statSync(file); } catch (_) { return []; }
  if (!stat.isFile() || stat.size > 4 * 1024 * 1024) return [];
  const buf = fs.readFileSync(file);
  if (buf.includes(0)) return [];
  const lines = buf.toString('utf8').split(/\r?\n/);
  const hits = [];
  for (let i = 0; i < lines.length; i++) {
    for (const rule of RULES) {
      const re = new RegExp(rule.re.source, rule.re.flags);
      if (re.test(lines[i])) hits.push(`${rel}:${i + 1}: possible ${rule.name} (value hidden)`);
    }
  }
  return hits;
}

const problems = forbiddenTrackedFiles().map((p) => `${p}: this file must stay local and must never be committed`);
const targets = filesToScan();
for (const f of targets) problems.push(...scan(f));

if (problems.length) {
  console.error('Secret scan FAILED:');
  for (const p of problems) console.error('  ' + p);
  console.error('Remove the secret, rotate it if it was real, and try again. Do not add exceptions without a security review.');
  process.exit(1);
}
console.log(`Secret scan passed (${targets.length} file(s) checked).`);

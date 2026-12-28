#!/usr/bin/env node
'use strict';

// Blocks secrets from entering the repository. Runs in CI, in the local
// pre-commit hook (against the staged Git blobs), and has a self-test for
// the staged-content bypass. It never prints the matched value.

const { execFileSync, spawnSync } = require('child_process');
const fs = require('fs');
const os = require('os');
const path = require('path');

const SELF = __filename;
const ROOT = path.resolve(__dirname, '..');
const BLOCKED_NAME = 'flaws.md';
const RULES = [
  { name: 'Telegram bot token', re: /\b\d{6,12}:[A-Za-z0-9_-]{30,}\b/g },
  { name: 'GitHub token', re: /\b(?:gh[pousr]_[A-Za-z0-9]{30,}|github_pat_[A-Za-z0-9_]{20,})\b/g },
  { name: 'Private key block', re: /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----/g },
  { name: 'AWS access key', re: /\bAKIA[0-9A-Z]{16}\b/g },
  { name: 'Google API key', re: /\bAIza[0-9A-Za-z_-]{35}\b/g },
  { name: 'Slack token', re: /\bxox[baprs]-[A-Za-z0-9-]{20,}\b/g },
];

function gitText(args, cwd = ROOT) {
  return execFileSync('git', args, {
    cwd, encoding: 'utf8', stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 32 * 1024 * 1024,
  });
}

function gitBuffer(args, cwd = ROOT) {
  return execFileSync('git', args, {
    cwd, stdio: ['ignore', 'pipe', 'pipe'], maxBuffer: 64 * 1024 * 1024,
  });
}

function names(args, cwd = ROOT) {
  return gitText(args, cwd).split('\0').filter(Boolean);
}

function isBlockedName(rel) {
  return path.posix.basename(rel.replace(/\\/g, '/')).toLowerCase() === BLOCKED_NAME;
}

// Returns every useful text view: UTF-8 and UTF-16 LE/BE (with or without BOM).
function textViews(buf) {
  const views = [buf.toString('utf8')];
  if (buf.length >= 2 && buf[0] === 0xff && buf[1] === 0xfe) {
    views.push(buf.subarray(2).toString('utf16le'));
  } else if (buf.length >= 2 && buf[0] === 0xfe && buf[1] === 0xff) {
    const sw = Buffer.from(buf.subarray(2));
    if (sw.length % 2 === 0) { sw.swap16(); views.push(sw.toString('utf16le')); }
  } else if (buf.length >= 8 && buf.length % 2 === 0) {
    let evenZero = 0;
    let oddZero = 0;
    const pairs = buf.length / 2;
    for (let i = 0; i < buf.length; i += 2) {
      if (buf[i] === 0) evenZero++;
      if (buf[i + 1] === 0) oddZero++;
    }
    if (oddZero > pairs * 0.3 && evenZero < pairs * 0.1) {
      views.push(buf.toString('utf16le'));
    } else if (evenZero > pairs * 0.3 && oddZero < pairs * 0.1) {
      const sw = Buffer.from(buf);
      sw.swap16();
      views.push(sw.toString('utf16le'));
    }
  }
  return views;
}

function scanBuffer(buf, rel) {
  const hits = new Set();
  for (const text of textViews(buf)) {
    const lines = text.split(/\r?\n/);
    for (let i = 0; i < lines.length; i++) {
      for (const rule of RULES) {
        const re = new RegExp(rule.re.source, rule.re.flags);
        if (re.test(lines[i])) hits.add(`${rel}:${i + 1}: possible ${rule.name} (value hidden)`);
      }
    }
  }
  return [...hits];
}

function isBlockedHit(hit) {
  const match = /: possible /.test(hit);
  const blocked = /must stay local/.test(hit);
  return match || blocked;
}

function scanFile(file) {
  const rel = path.relative(ROOT, file).split(path.sep).join('/') || path.basename(file);
  let buf;
  try { buf = fs.readFileSync(file); } catch (e) { return [`${rel}: could not read file (${e.code || e.message})`]; }
  return scanBuffer(buf, rel);
}

function collectTargets(mode, fileArg) {
  if (mode === '--file') return [{ rel: path.relative(ROOT, fileArg).split(path.sep).join('/') || path.basename(fileArg), load: () => fs.readFileSync(fileArg) }];
  if (mode === '--staged') {
    return names(['diff', '--cached', '--name-only', '--diff-filter=ACM', '-z']).map((rel) => ({
      rel,
      // Read the staged blob, not the working tree: this closes the bypass
      // where a secret is staged and then removed from the working copy.
      load: () => gitBuffer(['show', `:${rel}`]),
    }));
  }
  return names(['ls-files', '-z']).map((rel) => ({
    rel,
    load: () => fs.readFileSync(path.join(ROOT, rel)),
  }));
}

function runScan() {
  const args = process.argv.slice(2);
  const mode = args[0] || '';
  const fileArg = mode === '--file' ? path.resolve(args[1] || '') : '';
  if (mode === '--file' && !args[1]) {
    console.error('Usage: node build/check-secrets.js [--staged | --file <path> | --self-test]');
    process.exit(2);
  }
  const tracked = names(['ls-files', '-z']);
  const staged = names(['diff', '--cached', '--name-only', '--diff-filter=ACM', '-z']);
  const forbidden = [...new Set([...tracked, ...staged])].filter(isBlockedName);
  const problems = forbidden.map((p) => `${p}: this file must stay local and must never be committed`);

  const targets = collectTargets(mode, fileArg);
  for (const target of targets) {
    if (fileArg && isBlockedName(target.rel)) { problems.push(`${target.rel}: this file must stay local and must never be committed`); continue; }
    let buf;
    try { buf = target.load(); } catch (e) {
      problems.push(`${target.rel}: could not read content (${e.status ? 'git error ' + e.status : e.code || e.message})`);
      continue;
    }
    problems.push(...scanBuffer(buf, target.rel));
  }

  if (problems.length) {
    console.error('Secret scan FAILED:');
    for (const p of [...new Set(problems)]) console.error('  ' + p);
    console.error('Remove the secret, revoke it with the provider if it was real, and try again.');
    process.exit(1);
  }
  console.log(`Secret scan passed (${targets.length} file(s) checked).`);
}

function selfTest() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 't2d-secret-scan-'));
  const cleanup = () => { try { fs.rmSync(dir, { recursive: true, force: true }); } catch (_) {} };
  try {
    fs.mkdirSync(path.join(dir, 'build'));
    fs.copyFileSync(SELF, path.join(dir, 'build', 'check-secrets.js'));
    const g = (args) => execFileSync('git', args, { cwd: dir, stdio: ['ignore', 'pipe', 'pipe'] });
    const run = (mode) => spawnSync(process.execPath, [path.join(dir, 'build', 'check-secrets.js'), mode], { cwd: dir, encoding: 'utf8' });
    g(['init', '-q']);
    const fake = [String(123456789), 'A'.repeat(35)].join(':');
    fs.writeFileSync(path.join(dir, 'leaked.txt'), 'token ' + fake + '\n');
    g(['add', 'leaked.txt']);
    // Simulate the bypass: secret staged, then removed from the working tree.
    fs.writeFileSync(path.join(dir, 'leaked.txt'), 'clean\n');
    const bad = run('--staged');
    if (bad.status !== 1 || !String(bad.stderr).includes('possible Telegram bot token')) {
      throw new Error('staged secret bypass was not blocked');
    }
    g(['rm', '--cached', '-f', '-q', 'leaked.txt']);
    fs.writeFileSync(path.join(dir, 'clean.txt'), 'clean\n');
    g(['add', 'clean.txt']);
    const good = run('--staged');
    if (good.status !== 0) throw new Error('clean staged file was blocked: ' + good.stderr);
    fs.writeFileSync(path.join(dir, 'flaws.md'), 'local audit notes\n');
    g(['add', 'flaws.md']);
    const blocked = run('--staged');
    if (blocked.status !== 1 || !String(blocked.stderr).includes('must stay local')) {
      throw new Error('flaws.md staging was not blocked');
    }
    console.log('Secret scanner self-test passed (staged-secret bypass blocked, clean file allowed, flaws.md staging blocked).');
  } finally {
    cleanup();
  }
}

if (process.argv[2] === '--self-test') {
  try { selfTest(); } catch (e) { console.error('Secret scanner self-test FAILED: ' + (e.message || e)); process.exit(1); }
} else {
  runScan();
}

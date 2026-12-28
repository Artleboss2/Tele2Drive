'use strict';
// Start with Windows: the Run entry is written and read back from the per-user registry key.
// Uses a throw-away key under HKCU\Software so the real Run key is never touched.
const assert = require('assert/strict');
const { commandLine, getAutostart, setAutostart } = require('../src/autostart');
const { execFileSync } = require('child_process');

assert.equal(commandLine('C:\\Apps\\Tele2Drive.exe', ['--oculto']), '"C:\\Apps\\Tele2Drive.exe" --oculto');

if (process.platform !== 'win32') {
  assert.equal(getAutostart({ name: 'Tele2Drive', exePath: 'x.exe' }), false);
  console.log('test-autostart: skipped (not Windows)');
  process.exit(0);
}

const key = `HKCU\\Software\\Tele2Drive-test-${process.pid}`;
const opts = { key, name: 'Tele2Drive', exePath: 'C:\\Fake Folder\\Tele2Drive-Public-Portable.exe', args: ['--oculto'] };
try {
  assert.equal(getAutostart(opts), false, 'no entry yet');
  assert.equal(setAutostart(true, opts), true, 'entry written');
  assert.equal(getAutostart(opts), true, 'entry reads back');
  assert.equal(getAutostart({ ...opts, exePath: 'C:\\Other\\Tele2Drive.exe' }), false, 'stale path is not reported as enabled');
  assert.equal(setAutostart(false, opts), true, 'entry removed');
  assert.equal(getAutostart(opts), false, 'entry gone');
  assert.equal(setAutostart(false, opts), true, 'removing twice is fine');
  console.log('test-autostart: OK');
} finally {
  try { execFileSync('reg.exe', ['delete', key, '/f'], { windowsHide: true, stdio: 'ignore' }); } catch {}
}

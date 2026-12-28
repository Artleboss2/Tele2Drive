'use strict';
// "Start with Windows" for the Windows build. The per-user Run key is written directly:
// Electron's login item API stores the temporary extracted executable of the portable build,
// which is deleted on exit, so the app never started again after a reboot.
const { execFileSync } = require('child_process');

const RUN_KEY = 'HKCU\\Software\\Microsoft\\Windows\\CurrentVersion\\Run';

function commandLine(exePath, args = ['--oculto']) {
  const exe = String(exePath || '');
  return `"${exe}"` + (args && args.length ? ' ' + args.join(' ') : '');
}

function sameCommand(a, b) {
  const norm = (s) => String(s || '').replace(/\//g, '\\').replace(/\s+/g, ' ').trim().toLowerCase();
  return norm(a) === norm(b);
}

function queryValue(key, name) {
  try {
    const out = execFileSync('reg.exe', ['query', key, '/v', name], { windowsHide: true, encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] });
    const escaped = String(name).replace(/[.*+?^${}()|[\]\\]/g, '\\$&');
    const m = new RegExp(`^\\s*${escaped}\\s+REG_\\w+\\s+(.*)$`, 'mi').exec(out);
    return m ? m[1].trim() : null;
  } catch { return null; }
}

function options(o = {}) {
  return {
    key: o.key || process.env.T2D_AUTOSTART_KEY || RUN_KEY,
    name: String(o.name || 'Tele2Drive'),
    exePath: String(o.exePath || process.execPath),
    args: o.args || ['--oculto'],
  };
}

/** True when the Run entry exists and still points at this executable. */
function getAutostart(o) {
  if (process.platform !== 'win32') return false;
  const cfg = options(o);
  const value = queryValue(cfg.key, cfg.name);
  return !!value && sameCommand(value, commandLine(cfg.exePath, cfg.args));
}

/** Writes or removes the Run entry. Returns true when the key now has the requested state. */
function setAutostart(enabled, o) {
  if (process.platform !== 'win32') return false;
  const cfg = options(o);
  try {
    if (enabled) {
      const cmd = commandLine(cfg.exePath, cfg.args);
      execFileSync('reg.exe', ['add', cfg.key, '/v', cfg.name, '/t', 'REG_SZ', '/d', cmd, '/f'], { windowsHide: true, stdio: 'ignore' });
      return getAutostart(cfg);
    }
    if (queryValue(cfg.key, cfg.name) !== null) {
      execFileSync('reg.exe', ['delete', cfg.key, '/v', cfg.name, '/f'], { windowsHide: true, stdio: 'ignore' });
    }
    return !getAutostart(cfg);
  } catch { return false; }
}

module.exports = { commandLine, getAutostart, setAutostart, RUN_KEY };

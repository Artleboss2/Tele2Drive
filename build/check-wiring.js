// Static wiring check: every element id the renderer touches must exist in index.html,
// and the engine must expose the app-key helpers used by the IPC handlers.
const fs = require('fs');
const path = require('path');

const root = path.join(__dirname, '..');
const html = fs.readFileSync(path.join(root, 'renderer', 'index.html'), 'utf8');
const js = fs.readFileSync(path.join(root, 'renderer', 'app.js'), 'utf8');
const engine = fs.readFileSync(path.join(root, 'src', 'engine.js'), 'utf8');
const main = fs.readFileSync(path.join(root, 'main.js'), 'utf8');
const preload = fs.readFileSync(path.join(root, 'preload.js'), 'utf8');
const stub = fs.readFileSync(path.join(root, 'build', 'stub-preload.js'), 'utf8');
const readme = fs.readFileSync(path.join(root, 'README.md'), 'utf8');
const css = fs.readFileSync(path.join(root, 'renderer', 'style.css'), 'utf8');

const htmlIds = new Set([...html.matchAll(/\sid="([^"]+)"/g)].map((m) => m[1]));
const used = new Set([...js.matchAll(/\$\('([^']+)'\)/g)].map((m) => m[1]));
const missing = [...used].filter((id) => !htmlIds.has(id));

console.log('ids in html        :', htmlIds.size);
console.log('ids used by app.js :', used.size);
console.log('missing in html    :', missing.length ? missing.join(', ') : '(none)');

const checks = {
  'engine.apiKeySource': /apiKeySource\(\)\s*\{/.test(engine),
  'engine.setApiKey': /async setApiKey\(/.test(engine),
  'engine.clearApiKey': /async clearApiKey\(/.test(engine),
  'state exposes apiKey': /apiKey:\s*this\.apiKeySource\(\)/.test(engine),
  'ipc salvarChaveApi': /ipcMain\.handle\('salvarChaveApi'/.test(main),
  'ipc limparChaveApi': /ipcMain\.handle\('limparChaveApi'/.test(main),
  'preload exposes key fns': /salvarChaveApi:/.test(preload) && /limparChaveApi:/.test(preload),
  'ipc verificarAtualizacao': /ipcMain\.handle\('verificarAtualizacao'/.test(main),
  'engine.cancelarTransferencia': /cancelarTransferencia\(id\)\s*\{/.test(engine),
  'ipc cancelarTransferencia': /ipcMain\.handle\('cancelarTransferencia'/.test(main),
  'preload exposes cancel fn': /cancelarTransferencia:/.test(preload),
  'stub-preload knows cancel fn': stub.includes('cancelarTransferencia'),
  'preload exposes update fns': ['verificarAtualizacao:', 'ignorarAtualizacao:', 'abrirAtualizacao:']
    .every((k) => preload.includes(k)),
  'stub-preload knows update fns': ['verificarAtualizacao', 'ignorarAtualizacao', 'abrirAtualizacao']
    .every((k) => stub.includes(k)),
  // the update banner may only ever open this project's own release page
  'update link restricted': /url\.startsWith\(`https:\/\/github\.com\/\$\{atualizacao\.REPO\}\/releases\//.test(main),
  'no youtube link': !/youtube|YT_URL|abrirLink/i.test(main + js + html),
  'footer credit': /Modified by <b>dimzfrantic<\/b> · Based on Xerife TeleDisco/.test(html),
  // UI error-state, CSP, progress and docs checks (F-44, F-47)
  'CSP has no unsafe-inline': /style-src 'self'/.test(html) && !/unsafe-inline/.test(html),
  'CSP blocks plugins/forms': /object-src 'none'/.test(html) && /base-uri 'none'/.test(html) && /form-action 'none'/.test(html),
  'no inline style attributes': !/\sstyle=/.test(html + js),
  'activity uses progress element': js.includes('<progress class="barra-prog"') && css.includes('.barra-prog'),
  'sync progress uses engine fields': !/p\.vistos|p\.novos/.test(js) && /p\.feito/.test(js) && /p\.total/.test(js),
  'IPC calls have timeout and catch': /IPC_TIMEOUTS/.test(js) && /chamarApi\(/.test(js) && /setTimeout\(/.test(js) && /catch \(e\)/.test(js),
  'version badges current': /id="versaoApp">v0\.16\.0</.test(html) && /version-0\.16\.0/.test(readme),
  'theme and update source UI wired': ['temasCores', 'optTemaCor', 'optUpdateRepo', 'linkTema', 'favIcone'].every((id) => htmlIds.has(id)) && /instalarAtualizacao/.test(js),
  'docs match close and update behavior': /Closing the window/.test(readme) && /unmounts the drive/.test(readme) && /once an hour/.test(readme) && !/System tray:\*\*/.test(readme),
  'no tray promise in autostart label': !/minimized to the tray/.test(html),
  'import extra space documented': /use no extra Telegram space/.test(readme) && /use no extra Telegram space/.test(html),
};
let bad = 0;
for (const [k, v] of Object.entries(checks)) { console.log((v ? 'ok   ' : 'FAIL ') + k); if (!v) bad++; }
process.exit(missing.length || bad ? 1 : 0);

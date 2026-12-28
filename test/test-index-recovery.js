'use strict';
// Index recovery: a missing, empty or corrupt indice.json next to a valid indice-base.json must
// restore the real names instead of reading the channel index again (and losing folder names).
const assert = require('assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const { Engine } = require('../src/engine');

const baseJson = () => ({
  app: 'xerife-teledisco', version: 1, rev: 7,
  nodes: [
    { path: '/', type: 'dir' },
    { path: '/Videos', type: 'dir', mtime: 1 },
    { path: '/Videos/clip.mp4', type: 'file', size: 3, parts: [{ msgId: 42, size: 3 }], mtime: 1 },
  ],
  meta: {},
});

function makeEngine(dir) {
  return new Engine({ dataDir: dir, rclonePath: path.join(dir, 'no-rclone.exe'), config: {}, saveConfig: () => {}, log: () => {}, onState: () => {} });
}

(async () => {
  for (const mode of ['missing', 'empty-index', 'corrupt']) {
    const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tdindex-'));
    try {
      fs.writeFileSync(path.join(tmp, 'indice-base.json'), JSON.stringify(baseJson()));
      if (mode === 'empty-index') fs.writeFileSync(path.join(tmp, 'indice.json'), JSON.stringify({ app: 'xerife-teledisco', version: 1, rev: 0, nodes: [], meta: {} }));
      if (mode === 'corrupt') fs.writeFileSync(path.join(tmp, 'indice.json'), '{not json');
      const e = makeEngine(tmp);
      let asked = 0;
      e.tg = { findLatestIndex: async () => { asked++; return { igual: true }; } };
      await e._loadIndex(false);
      assert.ok(e.index.get('/Videos/clip.mp4'), mode + ': file restored from base');
      assert.ok(e.index.get('/Videos'), mode + ': folder name restored from base');
      assert.equal(e.index.get('/Videos/clip.mp4').parts[0].msgId, 42);
      assert.equal(asked, 1);
      if (mode !== 'missing') {
        const backups = fs.readdirSync(tmp).filter((f) => f.startsWith('indice.json.corrupt-'));
        assert.ok(backups.length >= 1, mode + ': damaged index kept as a copy');
      }
    } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
  }
  console.log('test-index-recovery: OK');
})().catch((e) => { console.error(e); process.exit(1); });

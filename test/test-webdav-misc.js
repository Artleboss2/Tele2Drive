'use strict';
// Split size safety and TeraCopy write probes.
const assert = require('assert/strict');
const fs = require('fs');
const os = require('os');
const path = require('path');
const http = require('http');
const { PART_SIZE, DriveServer } = require('../src/webdav');
const { IndexStore } = require('../src/index-store');

assert.ok(PART_SIZE <= 1800 * 1024 * 1024, 'split parts stay well under the Telegram 2 GB limit');
assert.ok(Math.ceil(PART_SIZE / (512 * 1024)) <= 4000, 'each part stays under 4,000 Telegram parts');

const put = (port, p, body) => new Promise((resolve, reject) => {
  const r = http.request({ host: '127.0.0.1', port, method: 'PUT', path: p, headers: { Authorization: 'Bearer t', 'Content-Length': body.length } }, (res) => { res.resume(); res.on('end', () => resolve(res.statusCode)); });
  r.on('error', reject);
  r.end(body);
});

(async () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'tdmisc-'));
  try {
    const index = new IndexStore(path.join(tmp, 'indice.json'));
    let uploads = 0;
    const storage = {
      novoEnvio: () => { uploads++; let n = 0; const id = uploads; return { escrever: async (b) => { n += b.length; }, concluir: async () => ({ msgId: id, size: n }), cancelar: () => {} }; },
      deleteMessages: async () => {},
    };
    const server = new DriveServer({ index, storage, token: 't', log: () => {} });
    const port = await server.listen(0);
    for (const name of ['TeraCopyTestFile', 'TeraCopyTestFile-1234567890']) {
      assert.equal(await put(port, '/' + name, Buffer.alloc(4096)), 201, name + ' accepted');
      assert.equal(index.get('/' + name), null, name + ' not stored');
    }
    assert.equal(uploads, 0, 'probe never reaches Telegram');
    assert.equal(await put(port, '/real.bin', Buffer.alloc(1024)), 201);
    assert.ok(index.get('/real.bin') && uploads === 1, 'normal file still uploads');
    await server.close();
    console.log('test-webdav-misc: OK');
  } finally { fs.rmSync(tmp, { recursive: true, force: true }); }
})().catch((e) => { console.error(e); process.exit(1); });

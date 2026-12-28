'use strict';
// Humanized sending wired into TelegramStorage: every part and the file message ask the pacer
// first, and the level decides how many parts of a file fly at once. Fake Telegram, no network.
const assert = require('assert/strict');
const { Api } = require('telegram');
const { TelegramStorage } = require('../src/telegram');

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));

async function run(level) {
  const tg = new TelegramStorage({ apiId: 1, apiHash: 'a'.repeat(32), session: '', humanizar: { enabled: true, level } });
  assert.equal(tg.human.enabled, true);
  const parts = new Map();
  let n = 1, simult = 0, maxSimult = 0;
  const calls = { pacePart: 0, paceMessage: 0, sendFile: 0 };
  tg.human.pacePart = async () => { calls.pacePart++; };
  tg.human.paceMessage = async () => { calls.paceMessage++; };
  tg.client.session = { dcId: 1 };
  tg.client.getSender = async () => ({
    async send(req) {
      simult++;
      maxSimult = Math.max(maxSimult, simult);
      await sleep(10);
      parts.set(req.filePart, Buffer.from(req.bytes));
      simult--;
      if (req instanceof Api.upload.SaveBigFilePart) assert.equal(req.fileTotalParts, tg._testParts, 'total parts');
      return true;
    },
  });
  tg.client.sendFile = async (peer, o) => {
    calls.sendFile++;
    assert.ok(o.forceDocument);
    return { id: n++ };
  };
  tg.peer = {};
  const size = 3 * 1024 * 1024 + 77;
  tg._testParts = Math.ceil(size / (512 * 1024));
  const envio = tg.novoEnvio({ nome: 'big.bin', tamanho: size });
  const data = Buffer.alloc(size, 7);
  for (let o = 0; o < size; o += 200 * 1024) await envio.escrever(data.subarray(o, o + 200 * 1024));
  const r = await envio.concluir('cap');
  assert.equal(r.size, size);
  assert.equal(calls.pacePart, tg._testParts, 'pacer asked once per part');
  assert.equal(calls.paceMessage, 1, 'pacer asked before the file message');
  assert.equal(calls.sendFile, 1);
  assert.equal(parts.size, tg._testParts);
  assert.ok(maxSimult <= tg.human.info().parallel, `parallel limit for ${level}`);
  if (level === 'cautious') assert.equal(maxSimult, 1, 'cautious sends one part at a time');
  // Small file: single SaveFilePart.
  calls.pacePart = 0; calls.paceMessage = 0;
  const small = tg.novoEnvio({ nome: 'small.txt', tamanho: 10 });
  await small.escrever(Buffer.alloc(10, 1));
  await small.concluir('c');
  assert.equal(calls.pacePart, 1);
  assert.equal(calls.paceMessage, 1);
  assert.equal(tg.setHumanizar({ enabled: false }).parallel, 6, 'turning it off restores 6 parallel parts');
}

(async () => {
  for (const level of ['cautious', 'balanced', 'fast']) await run(level);
  console.log('test-humanize-send: OK');
})().catch((e) => { console.error(e); process.exit(1); });

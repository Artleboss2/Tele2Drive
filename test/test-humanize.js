'use strict';
// Humanized sending: global pacing of upload parts and file messages, profiles, cancel.
const assert = require('assert/strict');
const { HumanizedPacer, HUMANIZE_PROFILES, normalizeHumanizeConfig } = require('../src/humanize');

assert.deepEqual(normalizeHumanizeConfig(undefined), { enabled: true, level: 'balanced' });
assert.deepEqual(normalizeHumanizeConfig({ enabled: false, level: 'cautious' }), { enabled: false, level: 'cautious' });
assert.deepEqual(normalizeHumanizeConfig({ level: 'nope' }), { enabled: true, level: 'balanced' });

(async () => {
  // Fake clock: the pacer must sleep outside of test time and record every wait.
  let now = 0;
  const waits = [];
  const sleep = async (ms) => { waits.push(ms); now += ms; };
  const fixed = () => 0; // always the low end of the random range, deterministic

  const off = new HumanizedPacer({ enabled: false, now: () => now, sleep, random: fixed });
  assert.equal(off.parallel, 6);
  await off.pacePart();
  await off.paceMessage();
  assert.deepEqual(waits, [], 'off: no pauses at all');
  assert.equal(off.info().enabled, false);

  // Balanced: 60..160 ms between parts, 4000..9000 ms between file messages.
  let nowB = 0;
  const waitsB = [];
  const b = new HumanizedPacer({
    enabled: true, level: 'balanced',
    now: () => nowB, sleep: async (ms) => { waitsB.push(ms); nowB += ms; }, random: fixed,
  });
  assert.equal(b.parallel, 2);
  assert.equal(b.info().label, 'Balanced');
  await b.pacePart();
  await b.pacePart();
  await b.pacePart();
  assert.deepEqual(waitsB, [60, 60], 'first part is free, then one gap per part');
  await b.paceMessage();
  const afterFirstMsg = waitsB.length;
  await b.paceMessage();
  const msgWait = waitsB.slice(afterFirstMsg).reduce((a, x) => a + x, 0);
  assert.equal(waitsB.slice(2, afterFirstMsg).length, 0, 'first message is free');
  assert.equal(msgWait, 4000, 'message cooldown is measured from the previous message');
  assert.ok(waitsB.slice(afterFirstMsg).every((x) => x <= 250), 'long waits happen in short slices so cancel works');

  // Random gap must stay inside the profile range.
  let nowR = 0;
  const seen = [];
  const r = new HumanizedPacer({
    enabled: true, level: 'cautious',
    now: () => nowR,
    sleep: async (ms) => { seen.push(ms); nowR += ms; },
    random: () => 0.5,
  });
  assert.equal(r.parallel, 1);
  await r.pacePart();
  await r.pacePart();
  assert.ok(seen[0] >= HUMANIZE_PROFILES.cautious.partGapMs[0] && seen[0] <= HUMANIZE_PROFILES.cautious.partGapMs[1]);
  assert.equal(seen[0], 250);

  // Concurrent callers are serialized: two parts requested together still get one gap between them.
  let nowC = 0;
  const starts = [];
  const c = new HumanizedPacer({
    enabled: true, level: 'fast',
    now: () => nowC, sleep: async (ms) => { nowC += ms; }, random: fixed,
  });
  await Promise.all([
    c.pacePart().then(() => starts.push(nowC)),
    c.pacePart().then(() => starts.push(nowC)),
    c.pacePart().then(() => starts.push(nowC)),
  ]);
  assert.deepEqual(starts, [0, 20, 40], 'parts from parallel uploads share one queue');

  // Cancel while waiting for a long message cooldown stops at once with an AbortError.
  let nowD = 0, cancelled = false;
  const d = new HumanizedPacer({
    enabled: true, level: 'cautious',
    now: () => nowD,
    sleep: async (ms) => { nowD += ms; if (nowD >= 250) cancelled = true; },
    random: fixed,
  });
  await d.paceMessage();
  let err = null;
  try { await d.paceMessage(() => cancelled); } catch (e) { err = e; }
  assert.ok(err && err.cancelled && err.name === 'AbortError');

  // An already cancelled upload never enters the queue.
  let called = false;
  await b.pacePart(() => true).then(() => { called = true; }, (e) => { assert.ok(e.cancelled); });
  assert.equal(called, false);

  // Turning humanized sending off applies immediately.
  const info = b.configure({ enabled: false });
  assert.equal(info.enabled, false);
  assert.equal(b.parallel, 6);
  const before = waitsB.length;
  await b.pacePart();
  await b.pacePart();
  assert.equal(waitsB.length, before, 'no pause after switching off');

  console.log('test-humanize: OK');
})().catch((e) => { console.error(e); process.exit(1); });

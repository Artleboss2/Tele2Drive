'use strict';
// Humanized sending: spreads upload parts and file messages with small random pauses, like a
// person using a normal Telegram client. A large copy or a folder with hundreds of small files
// stops hammering Telegram, so it does not trigger flood waits or get the API key banned.
//
// The pacer is global per TelegramStorage: parts from every upload in progress share one queue
// and one clock, and file messages (SendMedia) share another. It waits in small slices so a
// cancel does not have to sit through a long pause.

const PROFILES = {
  cautious: { label: 'Cautious', partGapMs: [150, 350], messageGapMs: [10000, 20000], parallel: 1 },
  balanced: { label: 'Balanced', partGapMs: [60, 160], messageGapMs: [4000, 9000], parallel: 2 },
  fast: { label: 'Fast', partGapMs: [20, 60], messageGapMs: [1500, 3500], parallel: 3 },
};
const DEFAULT_LEVEL = 'balanced';
const OFF_PARALLEL = 6; // UP_PARALELO in telegram.js: unchanged behaviour when humanized sending is off
const SLICE_MS = 250;

function cancelledError() {
  const e = new Error('Upload cancelled');
  e.name = 'AbortError';
  e.cancelled = true;
  return e;
}

/** { enabled, level } from config values; defaults to ON with the balanced pace. */
function normalizeHumanizeConfig(cfg) {
  const c = cfg && typeof cfg === 'object' ? cfg : {};
  return {
    enabled: c.enabled !== false,
    level: PROFILES[c.level] ? c.level : DEFAULT_LEVEL,
  };
}

class HumanizedPacer {
  constructor({ enabled = false, level = DEFAULT_LEVEL, log, random = Math.random, now = Date.now, sleep } = {}) {
    const c = normalizeHumanizeConfig({ enabled, level });
    this.log = log || (() => {});
    this.random = random;
    this.now = now;
    this.sleep = sleep || ((ms) => new Promise((r) => setTimeout(r, Math.max(0, ms))));
    this._partTail = Promise.resolve();
    this._msgTail = Promise.resolve();
    this._lastPartAt = -Infinity;
    this._lastMsgAt = -Infinity;
    this.configure(c);
  }

  configure({ enabled, level } = {}) {
    const c = normalizeHumanizeConfig({
      enabled: enabled !== undefined ? enabled : this.enabled,
      level: level !== undefined ? level : this.level,
    });
    this.enabled = c.enabled;
    this.level = c.level;
    this.profile = PROFILES[c.level];
    return this.info();
  }

  info() {
    return { enabled: this.enabled, level: this.level, label: this.profile.label, parallel: this.parallel };
  }

  get parallel() { return this.enabled ? this.profile.parallel : OFF_PARALLEL; }

  _gap([lo, hi]) {
    const span = Math.max(0, hi - lo);
    return lo + Math.floor(this.random() * (span + 1));
  }

  async _wait(ms, isCancelled) {
    let left = Math.max(0, Math.round(ms));
    while (left > 0) {
      if (isCancelled && isCancelled()) throw cancelledError();
      if (!this.enabled) return;
      const slice = Math.min(left, SLICE_MS);
      await this.sleep(slice);
      left -= slice;
    }
    if (isCancelled && isCancelled()) throw cancelledError();
  }

  async _slot(kind, isCancelled) {
    if (isCancelled && isCancelled()) throw cancelledError();
    if (!this.enabled) return;
    const tailName = kind === 'part' ? '_partTail' : '_msgTail';
    const lastName = kind === 'part' ? '_lastPartAt' : '_lastMsgAt';
    const previous = this[tailName];
    let release;
    this[tailName] = new Promise((resolve) => { release = resolve; });
    await previous.catch(() => {});
    try {
      if (isCancelled && isCancelled()) throw cancelledError();
      if (!this.enabled) return;
      const gap = this._gap(kind === 'part' ? this.profile.partGapMs : this.profile.messageGapMs);
      const elapsed = this.now() - this[lastName];
      if (elapsed < gap) await this._wait(gap - elapsed, isCancelled);
      if (isCancelled && isCancelled()) throw cancelledError();
      if (!this.enabled) return;
      this[lastName] = this.now();
    } finally {
      release();
    }
  }

  /** Call before every SaveFilePart / SaveBigFilePart request. One part at a time, all uploads. */
  pacePart(isCancelled) { return this._slot('part', isCancelled); }

  /** Call before every messages.SendMedia (one file, one split part, or an index backup message). */
  paceMessage(isCancelled) { return this._slot('message', isCancelled); }
}

module.exports = {
  HumanizedPacer,
  HUMANIZE_PROFILES: PROFILES,
  HUMANIZE_DEFAULT_LEVEL: DEFAULT_LEVEL,
  HUMANIZE_OFF_PARALLEL: OFF_PARALLEL,
  normalizeHumanizeConfig,
};

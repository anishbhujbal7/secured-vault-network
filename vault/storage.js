import fs from 'node:fs';
import path from 'node:path';

// Simple in-memory storage with optional append-only log persisted to a file.
export class VaultStorage {
  constructor(options = {}) {
    this.bindings = new Map(); // domain -> latest binding object
    this.log = []; // append-only log entries
    this.logFile = options.logFile || path.join(process.cwd(), 'vault_log.jsonl');
  }

  appendLog(entry) {
    const index = this.log.length;
    const withIndex = { index, time: Date.now(), ...entry };
    this.log.push(withIndex);
    try {
      fs.appendFileSync(this.logFile, JSON.stringify(withIndex) + '\n');
    } catch {}
    return index;
  }

  getLogFrom(start = 0) {
    if (start < 0) start = 0;
    return this.log.slice(start);
  }

  setBinding(domain, binding) {
    this.bindings.set(domain, binding);
  }

  getBinding(domain) {
    return this.bindings.get(domain) || null;
  }
}



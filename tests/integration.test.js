import { expect } from 'chai';
import childProcess from 'node:child_process';
import path from 'node:path';
import fs from 'node:fs';

function run(cmd, env = {}) {
  return childProcess.spawn(cmd, { shell: true, stdio: 'inherit', env: { ...process.env, ...env } });
}

function wait(ms) {
  return new Promise((r) => setTimeout(r, ms));
}

describe('Integration: Vault ↔ Server ↔ Client', function () {
  this.timeout(30000);
  let vaultProc, serverProc;

  before(async () => {
    // init vault keys
    await new Promise((resolve, reject) => {
      const p = run('npm run init:vault');
      p.on('exit', (code) => (code === 0 ? resolve() : reject(new Error('init vault failed'))));
    });
    vaultProc = run('npm run start:vault');
    await wait(1000);
  });

  after(() => {
    if (serverProc) serverProc.kill();
    if (vaultProc) vaultProc.kill();
  });

  it('should connect successfully with valid binding and pin', async () => {
    // generate cert and start server
    await new Promise((resolve, reject) => {
      const p = run('npm run gen:cert');
      p.on('exit', (code) => (code === 0 ? resolve() : reject(new Error('gen cert failed'))));
    });
    serverProc = run('npm run start:server');
    await wait(1500);

    // run client
    await new Promise((resolve, reject) => {
      const p = run('npm run start:client');
      p.on('exit', (code) => (code === 0 ? resolve() : reject(new Error('client failed'))));
    });
  });

  it('should reject on pin mismatch (negative)', async () => {
    await wait(500);
    const env = { EXPECTED_PIN_OVERRIDE: 'sha256/AAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAAA=' };
    const result = await new Promise((resolve) => {
      const p = run('npm run start:client', env);
      p.on('exit', (code) => resolve(code));
    });
    expect(result).to.not.equal(0);
  });
});



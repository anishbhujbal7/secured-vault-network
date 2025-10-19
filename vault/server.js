import express from 'express';
import fs from 'node:fs';
import path from 'node:path';
import sodium from 'libsodium-wrappers-sumo';
import { VaultStorage } from './storage.js';
import { canonicalJSONStringify, nowEpochSeconds } from '../common/utils.js';

const PORT = process.env.VAULT_PORT ? Number(process.env.VAULT_PORT) : 4000;

async function loadVaultKeys() {
  const dir = path.join(process.cwd(), 'vault', 'keys');
  const privPath = path.join(dir, 'vault_ed25519_private.key');
  const pubPath = path.join(dir, 'vault_ed25519_public.key');
  if (!fs.existsSync(privPath) || !fs.existsSync(pubPath)) {
    throw new Error('Vault keys not found. Run npm run init:vault');
  }
  const privateKey = Buffer.from(fs.readFileSync(privPath, 'utf8'), 'base64');
  const publicKey = Buffer.from(fs.readFileSync(pubPath, 'utf8'), 'base64');
  return { privateKey, publicKey };
}

function canonicalServerBinding(payload) {
  return canonicalJSONStringify({
    domain: payload.domain,
    ephemeral_pub: payload.ephemeral_pub,
    server_random: payload.server_random,
    valid_until: payload.valid_until,
    algorithm: 'X25519',
  });
}

function canonicalVaultBinding(binding) {
  return canonicalJSONStringify({
    domain: binding.domain,
    spki_pin: binding.spki_pin,
    ephemeral_pub: binding.ephemeral_pub,
    server_random: binding.server_random,
    signing_pub: binding.signing_pub,
    valid_until: binding.valid_until,
    policy: binding.policy,
  });
}

async function main() {
  await sodium.ready;
  const { privateKey: vaultSk, publicKey: vaultPk } = await loadVaultKeys();
  const storage = new VaultStorage();
  const app = express();
  app.use(express.json());

  app.get('/.well-known/vault-pubkey', (_req, res) => {
    res.json({ algorithm: 'Ed25519', public_key: Buffer.from(vaultPk).toString('base64') });
  });

  app.post('/register', (req, res) => {
    try {
      const {
        domain,
        signing_pub,
        spki_pin,
        ephemeral_pub,
        server_random,
        sig_server,
        valid_until,
        policy,
      } = req.body || {};

      if (!domain || !signing_pub || !spki_pin || !ephemeral_pub || !server_random || !sig_server || !valid_until) {
        return res.status(400).json({ error: 'missing fields' });
      }

      if (Number(valid_until) <= nowEpochSeconds()) {
        return res.status(400).json({ error: 'valid_until in the past' });
      }

      const serverPk = Buffer.from(signing_pub, 'base64');
      const sig = Buffer.from(sig_server, 'base64');
      const canonical = canonicalServerBinding({ domain, ephemeral_pub, server_random, valid_until });
      const ok = sodium.crypto_sign_verify_detached(sig, Buffer.from(canonical), serverPk);
      if (!ok) {
        return res.status(400).json({ error: 'invalid server signature' });
      }

      const binding = {
        domain,
        spki_pin,
        ephemeral_pub,
        server_random,
        signing_pub,
        valid_until: Number(valid_until),
        policy: policy || {
          min_tls: '1.3',
          allowed_curves: ['x25519'],
          allowed_ciphers: ['TLS_AES_128_GCM_SHA256'],
          allow_dns_resolution: true,
          allowed_ips: [],
          must_staple_ocsp: false,
          mtls_required: false,
        },
        sig_server,
      };

      const canonicalVault = canonicalVaultBinding(binding);
      const vaultSig = sodium.crypto_sign_detached(Buffer.from(canonicalVault), vaultSk);
      const logIndex = storage.appendLog({ type: 'register', domain, binding: binding, vault_sig: Buffer.from(vaultSig).toString('base64') });
      storage.setBinding(domain, { ...binding, vault_sig: Buffer.from(vaultSig).toString('base64'), log_index: logIndex });
      return res.json({ ok: true, log_index: logIndex });
    } catch (e) {
      console.error(e);
      return res.status(500).json({ error: 'internal' });
    }
  });

  app.get('/binding/:domain', (req, res) => {
    const domain = req.params.domain;
    const binding = storage.getBinding(domain);
    if (!binding) return res.status(404).json({ error: 'not found' });
    const canonicalVault = canonicalVaultBinding(binding);
    const vaultSig = sodium.crypto_sign_detached(Buffer.from(canonicalVault), vaultSk);
    return res.json({
      domain: binding.domain,
      spki_pin: binding.spki_pin,
      ephemeral_pub: binding.ephemeral_pub,
      server_random: binding.server_random,
      signing_pub: binding.signing_pub,
      policy: binding.policy,
      valid_until: binding.valid_until,
      sig_server: binding.sig_server,
      vault_sig: Buffer.from(vaultSig).toString('base64'),
      log_index: binding.log_index ?? 0,
    });
  });

  app.get('/log/:start', (req, res) => {
    const start = Number(req.params.start || 0);
    const entries = storage.getLogFrom(start);
    res.json({ start, entries });
  });

  app.listen(PORT, () => {
    console.log(`Vault listening on http://localhost:${PORT}`);
  });
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});



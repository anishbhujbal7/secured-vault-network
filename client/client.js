import axios from 'axios';
import tls from 'node:tls';
import dns from 'node:dns/promises';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import sodium from 'libsodium-wrappers-sumo';
import { canonicalJSONStringify, computeSpkiPinFromCertRaw, nowEpochSeconds } from '../common/utils.js';

const VAULT_URL = process.env.VAULT_URL || 'http://localhost:4000';
const DOMAIN = process.env.SERVER_DOMAIN || 'api.local';
const SERVER_PORT = process.env.SERVER_PORT ? Number(process.env.SERVER_PORT) : 4443;
const USE_CACHE = process.env.USE_CACHE === 'true';
const EXPECTED_PIN_OVERRIDE = process.env.EXPECTED_PIN_OVERRIDE || '';
const CACHE_PATH = path.join(process.cwd(), 'client', 'cache.json');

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

async function loadVaultPublicKey() {
  // In a real deployment, this is provisioned out-of-band. For demo, read from vault/keys.
  const pubPath = path.join(process.cwd(), 'vault', 'keys', 'vault_ed25519_public.key');
  const b64 = fs.readFileSync(pubPath, 'utf8');
  return Buffer.from(b64, 'base64');
}

async function fetchBinding(domain) {
  try {
    const resp = await axios.get(`${VAULT_URL}/binding/${encodeURIComponent(domain)}`, { timeout: 5000 });
    const data = resp.data;
    try {
      fs.mkdirSync(path.dirname(CACHE_PATH), { recursive: true });
      fs.writeFileSync(CACHE_PATH, JSON.stringify({ domain, binding: data }));
    } catch {}
    return data;
  } catch (e) {
    if (USE_CACHE && fs.existsSync(CACHE_PATH)) {
      const cached = JSON.parse(fs.readFileSync(CACHE_PATH, 'utf8'));
      if (cached.domain === domain) return cached.binding;
    }
    throw e;
  }
}

async function verifyVaultBinding(binding, vaultPk) {
  await sodium.ready;
  if (Number(binding.valid_until) <= nowEpochSeconds()) throw new Error('binding expired');
  const canonical = canonicalVaultBinding(binding);
  const sig = Buffer.from(binding.vault_sig, 'base64');
  const ok = sodium.crypto_sign_verify_detached(sig, Buffer.from(canonical), vaultPk);
  if (!ok) throw new Error('invalid vault signature');
}

async function resolveDomain(domain, policy) {
  if (policy && policy.allow_dns_resolution === false && Array.isArray(policy.allowed_ips) && policy.allowed_ips.length > 0) {
    return policy.allowed_ips[0];
  }
  const res = await dns.lookup(domain);
  return res.address;
}

async function connectPinnedTls({ address, domain, port, expectedPin, policy }) {
  const minVersion = (policy && policy.min_tls === '1.3') ? 'TLSv1.3' : 'TLSv1.2';
  const allowedCiphers = Array.isArray(policy?.allowed_ciphers) && policy.allowed_ciphers.length > 0 ? policy.allowed_ciphers.join(':') : undefined;
  const ecdhCurve = Array.isArray(policy?.allowed_curves) && policy.allowed_curves.map((c) => c.toLowerCase()).includes('x25519') ? 'X25519' : undefined;
  return new Promise((resolve, reject) => {
    const socket = tls.connect({
      host: address,
      port: port,
      servername: domain,
      minVersion,
      ciphers: allowedCiphers,
      ecdhCurve,
      rejectUnauthorized: false, // We pin instead of CA
      checkServerIdentity: (_host, cert) => {
        try {
          const pin = computeSpkiPinFromCertRaw(cert.raw);
          if (pin !== expectedPin) {
            throw new Error(`SPKI pin mismatch: got ${pin}, expected ${expectedPin}`);
          }
          return undefined; // accept
        } catch (e) {
          return e;
        }
      },
    }, () => {
      try {
        // Post-handshake policy verification
        const cipher = socket.getCipher();
        if (policy?.allowed_ciphers && Array.isArray(policy.allowed_ciphers)) {
          if (!policy.allowed_ciphers.includes(cipher.name)) {
            throw new Error(`Disallowed cipher: ${cipher.name}`);
          }
        }
        resolve(socket);
      } catch (e) {
        socket.destroy();
        reject(e);
      }
    });
    socket.once('error', (e) => reject(e));
  });
}

async function main() {
  await sodium.ready;
  const vaultPk = await loadVaultPublicKey();
  const binding = await fetchBinding(DOMAIN);
  await verifyVaultBinding(binding, vaultPk);
  const address = await resolveDomain(DOMAIN, binding.policy);
  const expectedPin = EXPECTED_PIN_OVERRIDE || binding.spki_pin;
  const socket = await connectPinnedTls({ address, domain: DOMAIN, port: SERVER_PORT, expectedPin, policy: binding.policy });
  socket.write('hello');
  socket.once('data', (data) => {
    console.log('client received:', data.toString());
    socket.end();
  });
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});



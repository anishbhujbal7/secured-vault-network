import fs from 'node:fs';
import path from 'node:path';
import tls from 'node:tls';
import net from 'node:net';
import axios from 'axios';
import sodium from 'libsodium-wrappers-sumo';
import crypto from 'node:crypto';
import { canonicalJSONStringify, computeSpkiPinFromCertRaw, nowEpochSeconds } from '../common/utils.js';

const DOMAIN = process.env.SERVER_DOMAIN || 'api.local';
const PORT = process.env.SERVER_PORT ? Number(process.env.SERVER_PORT) : 4443;
const VAULT_URL = process.env.VAULT_URL || 'http://localhost:4000';

function canonicalServerBinding(payload) {
  return canonicalJSONStringify({
    domain: payload.domain,
    ephemeral_pub: payload.ephemeral_pub,
    server_random: payload.server_random,
    valid_until: payload.valid_until,
    algorithm: 'X25519',
  });
}

async function ensureSigningKeys(dir) {
  await sodium.ready;
  const privPath = path.join(dir, 'server_ed25519_private.key');
  const pubPath = path.join(dir, 'server_ed25519_public.key');
  if (fs.existsSync(privPath) && fs.existsSync(pubPath)) {
    const sk = Buffer.from(fs.readFileSync(privPath, 'utf8'), 'base64');
    const pk = Buffer.from(fs.readFileSync(pubPath, 'utf8'), 'base64');
    return { sk, pk };
  }
  const { publicKey, privateKey } = sodium.crypto_sign_keypair();
  fs.mkdirSync(dir, { recursive: true });
  fs.writeFileSync(privPath, Buffer.from(privateKey).toString('base64'));
  fs.writeFileSync(pubPath, Buffer.from(publicKey).toString('base64'));
  return { sk: Buffer.from(privateKey), pk: Buffer.from(publicKey) };
}

function readTlsMaterial() {
  const certPath = path.join(process.cwd(), 'server', 'keys', 'server_cert.pem');
  const keyPath = path.join(process.cwd(), 'server', 'keys', 'server_key.pem');
  if (!fs.existsSync(certPath) || !fs.existsSync(keyPath)) {
    throw new Error('TLS cert/key not found. Run: npm run gen:cert');
  }
  const certPem = fs.readFileSync(certPath);
  const keyPem = fs.readFileSync(keyPath);
  return { certPem, keyPem };
}

async function registerWithVault({ domain, signingPk, signingSk, spkiPin, ephPub, serverRandom, validUntil }) {
  const canonical = canonicalServerBinding({ domain, ephemeral_pub: ephPub, server_random: serverRandom, valid_until: validUntil });
  const sig = sodium.crypto_sign_detached(Buffer.from(canonical), signingSk);
  const payload = {
    domain,
    signing_pub: Buffer.from(signingPk).toString('base64'),
    spki_pin: spkiPin,
    ephemeral_pub: ephPub,
    server_random: serverRandom,
    sig_server: Buffer.from(sig).toString('base64'),
    valid_until: validUntil,
    policy: {
      min_tls: '1.3',
      allowed_curves: ['x25519'],
      allowed_ciphers: ['TLS_AES_128_GCM_SHA256'],
      allow_dns_resolution: false,
      allowed_ips: ['127.0.0.1'],
      must_staple_ocsp: false,
      mtls_required: false,
    },
  };
  const resp = await axios.post(`${VAULT_URL}/register`, payload, { timeout: 5000 });
  if (!resp.data || !resp.data.ok) {
    throw new Error('Vault registration failed');
  }
  return resp.data;
}

async function main() {
  await sodium.ready;
  const keyDir = path.join(process.cwd(), 'server', 'keys');
  const { certPem, keyPem } = readTlsMaterial();

  // Compute SPKI pin from certificate
  const x509 = new crypto.X509Certificate(certPem);
  const spkiDer = x509.publicKey.export({ type: 'spki', format: 'der' });
  const spkiPin = 'sha256/' + crypto.createHash('sha256').update(spkiDer).digest('base64');

  const { sk: signingSk, pk: signingPk } = await ensureSigningKeys(keyDir);

  // Ephemeral X25519 and server_random
  const ephKeypair = sodium.crypto_kx_keypair();
  const ephPub = Buffer.from(ephKeypair.publicKey).toString('base64');
  const serverRandom = crypto.randomBytes(32).toString('base64');
  const validUntil = nowEpochSeconds() + 3600; // 1 hour

  await registerWithVault({ domain: DOMAIN, signingPk, signingSk, spkiPin, ephPub, serverRandom, validUntil });

  // Create TLS server
  const server = tls.createServer({
    key: keyPem,
    cert: certPem,
    requestCert: false,
    minVersion: 'TLSv1.3',
  }, (socket) => {
    socket.setEncoding('utf8');
    socket.on('data', (data) => {
      // Simple echo protocol
      socket.write(`echo:${data}`);
    });
  });

  server.listen(PORT, () => {
    console.log(`Server TLS listening on 0.0.0.0:${PORT} for ${DOMAIN}`);
  });
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});



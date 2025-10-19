import fs from 'node:fs';
import path from 'node:path';
import forge from 'node-forge';

function generateSelfSigned(domain) {
  const keys = forge.pki.rsa.generateKeyPair(2048);
  const cert = forge.pki.createCertificate();
  cert.publicKey = keys.publicKey;
  cert.serialNumber = String(Math.floor(Math.random() * 1e16));
  const now = new Date();
  cert.validity.notBefore = new Date(now.getTime() - 5 * 60 * 1000);
  cert.validity.notAfter = new Date(now.getTime() + 365 * 24 * 60 * 60 * 1000);
  const attrs = [{ name: 'commonName', value: domain }];
  cert.setSubject(attrs);
  cert.setIssuer(attrs);
  cert.setExtensions([
    { name: 'basicConstraints', cA: false },
    { name: 'keyUsage', digitalSignature: true, keyEncipherment: true },
    { name: 'extKeyUsage', serverAuth: true },
    { name: 'subjectAltName', altNames: [{ type: 2, value: domain }] },
  ]);
  cert.sign(keys.privateKey, forge.md.sha256.create());
  const pemCert = forge.pki.certificateToPem(cert);
  const pemKey = forge.pki.privateKeyToPem(keys.privateKey);
  return { cert: pemCert, key: pemKey };
}

function main() {
  const domain = process.env.SERVER_DOMAIN || 'api.local';
  const outDir = path.join(process.cwd(), 'server', 'keys');
  if (!fs.existsSync(outDir)) fs.mkdirSync(outDir, { recursive: true });
  const { cert, key } = generateSelfSigned(domain);
  fs.writeFileSync(path.join(outDir, 'server_cert.pem'), cert);
  fs.writeFileSync(path.join(outDir, 'server_key.pem'), key);
  console.log('Generated self-signed certificate for', domain);
}

main();



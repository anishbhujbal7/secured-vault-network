import crypto from 'node:crypto';

// Deterministic canonical JSON stringify with sorted keys
export function canonicalJSONStringify(obj) {
  if (obj === null || typeof obj !== 'object') {
    return JSON.stringify(obj);
  }
  if (Array.isArray(obj)) {
    return '[' + obj.map((item) => canonicalJSONStringify(item)).join(',') + ']';
  }
  const keys = Object.keys(obj).sort();
  const parts = keys.map((k) => {
    return JSON.stringify(k) + ':' + canonicalJSONStringify(obj[k]);
  });
  return '{' + parts.join(',') + '}';
}

// Compute SPKI pin: sha256/BASE64(SPKI_DER)
export function computeSpkiPinFromCertRaw(certRawBuffer) {
  const x509 = new crypto.X509Certificate(certRawBuffer);
  const spkiDer = x509.publicKey.export({ type: 'spki', format: 'der' });
  const hash = crypto.createHash('sha256').update(Buffer.from(spkiDer)).digest('base64');
  return `sha256/${hash}`;
}

export function computeSpkiPinFromSpkiDer(spkiDerBuffer) {
  const hash = crypto.createHash('sha256').update(Buffer.from(spkiDerBuffer)).digest('base64');
  return `sha256/${hash}`;
}

export function nowEpochSeconds() {
  return Math.floor(Date.now() / 1000);
}



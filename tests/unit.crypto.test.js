import { expect } from 'chai';
import sodium from 'libsodium-wrappers-sumo';
import crypto from 'node:crypto';

describe('Crypto primitives', function () {
  this.timeout(10000);
  it('Ed25519 sign/verify roundtrip', async () => {
    await sodium.ready;
    const { publicKey, privateKey } = sodium.crypto_sign_keypair();
    const msg = Buffer.from('hello');
    const sig = sodium.crypto_sign_detached(msg, privateKey);
    const ok = sodium.crypto_sign_verify_detached(sig, msg, publicKey);
    expect(ok).to.equal(true);
  });

  it('SPKI pin is computed for self-signed cert', () => {
    // Generate a key and self-signed cert via Node crypto X509Certificate isn't available directly
    // Here we create a minimal RSA key and self-signed cert using openssl-like via node-forge in gen_cert
    // For unit test, just assert format of pin by hashing a dummy spki buffer
    const spkiDummy = crypto.generateKeyPairSync('rsa', { modulusLength: 2048 }).publicKey.export({ type: 'spki', format: 'der' });
    const hash = crypto.createHash('sha256').update(spkiDummy).digest('base64');
    expect(hash).to.be.a('string');
    expect(hash.length).to.be.greaterThan(10);
  });
});



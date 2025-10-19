import fs from 'node:fs';
import path from 'node:path';
import sodium from 'libsodium-wrappers-sumo';

async function main() {
  await sodium.ready;
  const dir = path.join(process.cwd(), 'vault', 'keys');
  if (!fs.existsSync(dir)) fs.mkdirSync(dir, { recursive: true });
  const privPath = path.join(dir, 'vault_ed25519_private.key');
  const pubPath = path.join(dir, 'vault_ed25519_public.key');
  if (fs.existsSync(privPath) && fs.existsSync(pubPath)) {
    console.log('Vault keys already exist.');
    return;
  }
  const { publicKey, privateKey } = sodium.crypto_sign_keypair();
  fs.writeFileSync(privPath, Buffer.from(privateKey).toString('base64'));
  fs.writeFileSync(pubPath, Buffer.from(publicKey).toString('base64'));
  console.log('Vault keys generated. Public key (base64):');
  console.log(Buffer.from(publicKey).toString('base64'));
}

main().catch((e) => {
  console.error(e);
  process.exit(1);
});



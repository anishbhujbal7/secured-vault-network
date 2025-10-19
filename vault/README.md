## Vault (Prototype)

Express-based Vault service that signs domain→public-key bindings (SPKI pins) using Ed25519. Maintains an in-memory append-only transparency log.

Run

- Install deps in repo root: `npm install`
- Generate vault keys: `npm run init:vault`
- Start vault: `npm run start:vault`

Endpoints

- POST `/register`
- GET `/binding/:domain`
- GET `/log/:start`
- GET `/.well-known/vault-pubkey`

Notes

- Keys are stored in `vault/keys` (base64). For production, use HSM/KMS and mTLS.
- Log is in-memory and mirrored to `vault_log.jsonl`.
- Canonical JSON is used for signatures.



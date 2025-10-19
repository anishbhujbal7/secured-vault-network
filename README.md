
## Hybrid Vault (no CA) - Node.js Prototype

This repository contains a prototype implementation of a hybrid Vault-based PKI system where Vault is the sole trust anchor (no external CA). It includes:

- `vault/` — Vault service (Express) that verifies server registrations and signs bindings.
- `server/` — Example self-signed TLS server that registers its binding with Vault.
- `client/` — Client that fetches and verifies Vault binding, pins SPKI, and connects via TLS.
- `tests/` — Unit and integration tests.

Quick demo

1. Install: `npm install`
2. Start Vault: `npm run init:vault && npm run start:vault`
3. In another terminal, generate cert and start server: `npm run gen:cert && npm run start:server`
4. In another terminal, run client: `npm run start:client`

Scripts

- `npm run start:vault` — start Vault service
- `npm run init:vault` — generate Vault Ed25519 keys
- `npm run gen:cert` — generate self-signed certificate for server
- `npm run start:server` — start example TLS server
- `npm run start:client` — run example client
- `npm test` — run unit/integration tests

Security notes (prototype)

- Vault keys are stored in files; use HSM/KMS in production
- Use HTTPS/mTLS for Vault API in production
- Implement persistent, auditable transparency log (Merkle tree) for production
- Bootstrap Vault public key via secure provisioning



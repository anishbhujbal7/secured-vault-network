## Example TLS Server

Generates Ed25519 signing keys, X25519 ephemeral key, a self-signed TLS certificate, registers with Vault, and exposes a TLS endpoint.

Run

- Install deps at repo root: `npm install`
- Generate TLS cert: `npm run gen:cert`
- Start server: `npm run start:server`

Env

- `SERVER_DOMAIN` (default `api.local`)
- `SERVER_PORT` (default `4443`)
- `VAULT_URL` (default `http://localhost:4000`)

Note: Certificate is self-signed. Clients pin SPKI instead of using CA validation.



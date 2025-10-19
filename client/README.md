## Client

Fetches binding from Vault, verifies Vault signature, enforces policy, resolves address, and connects via TLS with SPKI pinning.

Run

- Ensure Vault and Server are running
- `npm run start:client`

Env

- `VAULT_URL` (default `http://localhost:4000`)
- `SERVER_DOMAIN` (default `api.local`)
- `SERVER_PORT` (default `4443`)
- `USE_CACHE` (set `true` to allow cached binding on Vault outage)
- `EXPECTED_PIN_OVERRIDE` (for negative tests; forces pin mismatch)



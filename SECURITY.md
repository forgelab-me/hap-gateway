# Security policy

## Supported versions

Only the latest release receives security fixes.

## Reporting a vulnerability

Please **do not open a public issue** for a security problem. Use GitHub's private vulnerability
reporting: *Security* tab → *Report a vulnerability* on
[forgelab-me/hap-gateway](https://github.com/forgelab-me/hap-gateway/security/advisories/new).

Include the version, a description of the impact and steps to reproduce. You will get an answer as soon as
possible, and credit in the release notes if you wish.

## Scope and design notes

hap-gateway holds the keys that let it control your accessories, so please keep these points in mind when
reporting or deploying:

- `pairings.json` in the data directory holds the **private keys of every pairing**: anyone who reads it can
  control the paired accessories. Keep the volume private and back it up somewhere private.
- The **bootstrap token** (`HAPGW_TOKEN`, or `<data>/api-token`) is an all-powerful credential, a recovery path
  if every administrator is locked out. Treat it like a root password.
- **Without a certificate the gateway speaks plain HTTP**: passwords, session cookies and API keys travel in
  clear. Serve HTTPS (`HAPGW_TLS_CERT` / `HAPGW_TLS_KEY`) or put a TLS-terminating reverse proxy in front of it,
  and do not expose the port to the Internet.
- Passwords are stored as scrypt hashes, API keys as hashes (the secret is shown once), and sign-in attempts
  are throttled. API keys never carry administration rights.
- The image runs as an unprivileged user (uid 10001) and needs no capability: run it with `cap_drop: [ALL]` and
  `no-new-privileges`.
- Never include tokens, API keys, setup codes, pairing files or private keys in an issue or a log excerpt.

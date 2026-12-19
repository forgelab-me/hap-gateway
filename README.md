# hap-gateway

[![Tests](https://github.com/forgelab-me/hap-gateway/actions/workflows/tests.yml/badge.svg)](https://github.com/forgelab-me/hap-gateway/actions/workflows/tests.yml)
[![Docker](https://github.com/forgelab-me/hap-gateway/actions/workflows/docker.yml/badge.svg)](https://github.com/forgelab-me/hap-gateway/actions/workflows/docker.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

A small, headless **HomeKit controller** with an HTTP API.

Many devices (thermostats, plugs, sensors, lights...) speak the HomeKit Accessory Protocol (HAP) over
your LAN. You do **not** need an Apple device to talk to them: any controller can pair with them using
the 8-digit setup code. `hap-gateway` is such a controller, packaged as a service you can drive from
anything that speaks HTTP:

- pair an accessory once, keys are stored on disk;
- list its services and characteristics, read and write values;
- get changes pushed to you as server-sent events (HomeKit accessories push their own state changes).

It is built on [aiohomekit](https://github.com/Jc2k/aiohomekit) (Apache-2.0), the library Home Assistant
uses. It is **not** a HomeKit *bridge*: it does not expose your devices *to* Apple Home - it is the other
direction.

> Not affiliated with or endorsed by Apple. "HomeKit" is a trademark of Apple Inc. IP accessories only
> (Wi-Fi / Ethernet); Bluetooth and Thread accessories are out of scope for now.

Status: **0.1, experimental.** Tested against an ecobee SmartThermostat with remote sensors only.

## Run

HomeKit accessories announce themselves with mDNS multicast, so the gateway must see your LAN: on Linux
use host networking.

```bash
docker run -d --name hap-gateway --network host -v hap-gateway-data:/data ghcr.io/forgelab-me/hap-gateway:latest
docker logs hap-gateway   # (on first start the generated token is stored in /data/api-token, not logged)
docker exec hap-gateway cat /data/api-token
```

Always mount `/data`: it holds the pairing keys and the accounts. The image deliberately declares no
`VOLUME`, so forgetting `-v` does not silently create an anonymous one; the gateway logs a warning instead.
The image runs as uid/gid 10001. A named volume gets the right owner by itself; with a **bind mount**, give
the folder to that user first (`chown 10001 /path/on/host`), otherwise the gateway stops at startup with a
message saying so. `HAPGW_HOST` and `HAPGW_PORT` are honoured by the container's health check. Builds are
reproducible: the base image is pinned by digest and the Python dependencies by `requirements.lock`
(hash-checked; regeneration command in its header).

With Compose:

```yaml
services:
  hap-gateway:
    image: ghcr.io/forgelab-me/hap-gateway:latest
    restart: unless-stopped
    network_mode: host        # mDNS discovery needs to see the LAN
    volumes:
      - hap-gateway-data:/data
    cap_drop: [ALL]
    security_opt:
      - no-new-privileges:true

volumes:
  hap-gateway-data:
```

To build the image yourself: `docker build -t hap-gateway .`. Or from source (Python 3.11+): `pip install .` then
`hap-gateway`.

| Variable | Default | |
|---|---|---|
| `HAPGW_DATA` | `./data` (`/data` in the image) | `pairings.json` (**private keys - back it up, never share it**), `auth.db` (accounts, API keys, sessions) and `api-token` |
| `HAPGW_TOKEN` | generated into `<data>/api-token` | the **bootstrap token**: creates the first account, and works as an all-powerful credential (see below) |
| `HAPGW_HOST` / `HAPGW_PORT` | `0.0.0.0` / `8480` | listen address |
| `HAPGW_LOG` | `INFO` | log level |
| `HAPGW_TLS_CERT` / `HAPGW_TLS_KEY` | unset | PEM certificate (with its chain) and private key: set them and the gateway serves **HTTPS**, see below |

## TLS

**Without a certificate the gateway speaks plain HTTP**: passwords, session cookies and API keys travel in
clear on your network. Keep it on a trusted LAN, or do one of these two things.

**Serve HTTPS from the gateway.** Set `HAPGW_TLS_CERT` to a PEM certificate (put the intermediate
certificates after it) and `HAPGW_TLS_KEY` to its private key, which must not be password protected. If the
certificate file also holds the key, leave `HAPGW_TLS_KEY` out. The plain HTTP port is then gone: the same
`HAPGW_PORT` answers HTTPS only, and the session cookie is `Secure` by itself. A wrong path, a file that is
not PEM or a key that does not match stops the start with a message. The container's healthcheck follows
(it dials `127.0.0.1` and does not check the certificate: it only asks whether the process is up).

- The certificate is **read once, at start**. After a renewal, restart the container.
- Browse to a name the certificate is issued for, not to the IP, or the browser will warn.
- Mount the files read-only, for instance `-v ./tls:/run/secrets:ro`, readable by uid 10001. With Compose,
  `secrets:` can hand them over without a copy on the host; Compose then writes the secret files inside the
  container, so the service cannot use `read_only: true`.

**Or put a TLS-terminating reverse proxy in front.** Then set `FORWARDED_ALLOW_IPS` to the proxy's address
so uvicorn trusts `X-Forwarded-Proto`, which is what makes the session cookie `Secure`; login throttling
counts per client address, which is the proxy's unless it is trusted the same way. With `--network host`
(needed for mDNS) the container is on no Docker network, so a Traefik cannot discover it through labels:
declare it in the file provider, pointing at the host's address and `HAPGW_PORT`. The port itself stays open
in clear on every interface, so restrict it with `HAPGW_HOST` or the firewall.

## Accounts, roles and API keys

**First start.** Open `http://<gateway>:8480/ui/`. With no account yet, the page asks you to create the first
administrator and to paste the bootstrap token (`HAPGW_TOKEN`, or `docker exec hap-gateway cat /data/api-token`)
to prove you own the host. Without a browser: `hap-gateway users add NAME --role admin` (reads the data
directory directly; `--password-stdin` for scripts).

**Accounts** sign in to the UI (username + password, 10 characters minimum, stored as scrypt hashes) and
get an `HttpOnly`, `SameSite=Strict` session cookie, valid 7 days of inactivity and 30 days at most. A role
decides what the account can do:

| Role | Can |
|---|---|
| `admin` | everything, including accounts and API keys |
| `operator` | read, and change values |
| `viewer` | read only |

**API keys** are for programs (a script, an automation tool...). Create them in the UI (**Access** tab)
or with `POST /v1/keys`. A key looks like `hapgw_<id>_<secret>`, is shown **once**, and only a hash of it is
stored. Each key has:

| Scope | Allows |
|---|---|
| `accessories:read` | read accessories, values, and the live event stream |
| `accessories:write` | change values |
| `pairings:read` | list pairings and the network discovery |
| `pairings:manage` | pair and unpair (not available to a key restricted to some pairings) |

Optionally it is **restricted to some pairings** (it then cannot even see the others exist) and can
**expire**. Keys never carry administration rights: only accounts (and the bootstrap token) manage accounts
and keys. Revoke a key at any time; it stops working immediately.

The **bootstrap token** stays valid as an all-powerful credential (it is the recovery path if every
administrator is locked out). Treat it like a root password: to rotate it, change `HAPGW_TOKEN` or delete
`<data>/api-token` and restart. Failed sign-ins are throttled (5 per username and 30 per client address, per
5 minutes).

## Admin UI

Open `http://<gateway>:8480/ui/`. No build step, no external resource (it works offline on a LAN). What you
see depends on your role:

- **Network** - what is announced on the LAN, with its status (*ready to pair*, *paired to another
  controller*, *managed here*), and a **Pair…** form for the 8-digit setup code.
- **Pairings** - connection state and last error per pairing, **Remove**.
- **Accessories** - current values, updated live. The **Controls** view shows each accessory as a card
  (switches, sliders, choices, numbers with their unit); the **Inspector** view lists every service and
  characteristic with its instance id and limits, hidden and binary ones behind a checkbox. Writable
  values can be edited in place (limits and allowed values come from the accessory). The filter matches
  accessory names, services, characteristics and values.
- **Access** (admins) - accounts (add, change role, reset password, disable, delete) and API keys (create
  with scopes / pairings / expiry, revoke).
- **Account** - who you are, your permissions, change your password.

The page is static and talks to the API with your session cookie: no credential is ever readable by script.
A strict Content-Security-Policy is sent with it and accessory names are only ever rendered as text.

## Pair an accessory

You can do this from the **Network** tab of the UI, or with the API:

```bash
T=hapgw_...   # an API key with pairings:read + pairings:manage (or the bootstrap token); H below
H=http://localhost:8480

# 1. what is on the network? (accessories already paired elsewhere show paired_to_a_controller=true)
curl -H "Authorization: Bearer $T" $H/v1/discovery

# 2. pair: the accessory must not be paired to another controller (remove it there, or reset its HomeKit pairing)
curl -X POST -H "Authorization: Bearer $T" -H 'Content-Type: application/json' \
     -d '{"device_id":"aa:bb:cc:dd:ee:ff","setup_code":"123-45-678","alias":"ecobee"}' $H/v1/pairings
```

Pairing can take up to ~40 s. Some accessories are slow to accept their first connection: the gateway
retries on its own, `GET /v1/pairings` shows `available` and `last_error`.

## API

Interactive docs at `/docs` (OpenAPI at `/openapi.json`). Programs send `Authorization: Bearer <API key>` (or the
bootstrap token); the UI uses its session cookie. Each route needs the scope shown.

| | |
|---|---|
| `GET /healthz` | liveness, no auth |
| `GET /v1/discovery` | `pairings:read` - accessories announced on the LAN |
| `GET /v1/pairings` · `GET /v1/pairings/{alias}` | `pairings:read` |
| `POST /v1/pairings` · `DELETE /v1/pairings/{alias}?force=` | `pairings:manage` |
| `GET /v1/accessories?pairing=` | `accessories:read` - accessory trees with last known values |
| `GET /v1/pairings/{alias}/accessories/{aid}/characteristics/{iid}?live=` | `accessories:read` - one characteristic |
| `PUT` same path, body `{"value": 22.5}` | `accessories:write` - validated against the characteristic's format, range and valid values |
| `GET /v1/events?pairing=` | `accessories:read` - server-sent events, one `characteristic` event per change |
| `/v1/users`, `/v1/keys` | `admin` - accounts and API keys |
| `/v1/auth/status` · `/setup` · `/login` · `/logout` · `/me` · `/password` · `/scopes` | sign-in flow and "who am I" |

Characteristics carry the HAP type as a readable `type` (`temperature_current`, `temperature_target`...)
and the raw `type_uuid`; vendor-specific ones without a known name keep their UUID as `type`.

```bash
curl -N -H "Authorization: Bearer $T" $H/v1/events
# event: characteristic
# data: {"pairing":"ecobee","aid":1,"iid":20,"type":"temperature_target","value":22.5,"ts":"..."}
curl -X PUT -H "Authorization: Bearer $T" -H 'Content-Type: application/json' -d '{"value":22.5}' \
     $H/v1/pairings/ecobee/accessories/1/characteristics/20
```

Errors are `{"error": {"code": "...", "message": "..."}}` with the usual statuses (400 bad request, 401 no/invalid
credentials, 403 missing scope or not writable, 404 (also for a pairing your key may not see), 409 conflict, 422 invalid value, 429 accessory is rate-limiting, 502 the accessory
refused, 503 accessory unreachable).

## Develop

```bash
python -m venv .venv && .venv/bin/pip install -e '.[dev]' && .venv/bin/pytest
```

`python proto/demo_server.py` runs the real API and UI against a fake thermostat (no network, no hardware;
bootstrap token `demo`, http://127.0.0.1:8490/ui/ - the first visit shows the account setup; accounts live in memory) - handy to work on the UI. The rest of `proto/` holds the
throwaway scripts used to explore a real accessory (discover, pair, dump, write test).

## Contributing

Issues and pull requests are welcome, see [CONTRIBUTING.md](CONTRIBUTING.md). To report a vulnerability, see
[SECURITY.md](SECURITY.md). Changes are listed in [CHANGELOG.md](CHANGELOG.md).

## License

MIT. Depends on aiohomekit (Apache-2.0).

# Contributing

Thanks for your interest in hap-gateway! Issues and pull requests are welcome.

## Development

Python 3.11 or newer is required.

```sh
python -m venv .venv
.venv/bin/pip install -e '.[dev]'     # .venv\Scripts\pip on Windows
.venv/bin/pytest
```

The tests use a fake aiohomekit pairing: no network, no accessory and no Apple device are needed.

`python proto/demo_server.py` runs the real API and UI against a fake thermostat (bootstrap token `demo`,
<http://127.0.0.1:8490/ui/>), which is handy to work on the UI. The other scripts in `proto/` are throwaway
tools to explore a real accessory and need one on your network.

Build the image with `docker build -t hap-gateway .`. After changing `dependencies` in `pyproject.toml`,
regenerate `requirements.lock` with the command in its header.

## Guidelines

- Keep pull requests focused and add tests for behaviour changes.
- Never commit pairing files, tokens, setup codes, certificates or keys (`data/`, `.env`, `*.pem`, `*.key`
  are git-ignored). Use neutral values (`aa:bb:cc:dd:ee:ff`, `123-45-678`) in tests and docs.
- Update `CHANGELOG.md` under *Unreleased* and the README when behaviour or configuration changes.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/): `type(scope): subject`
  in the imperative, 72 characters at most (`feat`, `fix`, `security`, `perf`, `refactor`, `deps`, `docs`,
  `test`, `ci`, `build`, `chore`). They decide the version of the next release.

## Reporting bugs

Include the hap-gateway version (`/v1/auth/status` shows it), the accessory model, and the relevant log lines
with secrets removed. For security issues, see [SECURITY.md](SECURITY.md).

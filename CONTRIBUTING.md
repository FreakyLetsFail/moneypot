# Contributing to Moneypot

Issues and pull requests in English or German are welcome. Good first contributions include testing the installers on a disposable Linux VM, improving keyboard navigation and documenting deployment constraints. Use [private reporting](SECURITY.md) for security issues.

## Getting started

Fork this repository, create a branch from `main` and run `./demo.sh` for the local dashboard. Use Python 3.13 with venv and OpenSSL, Node.js 24 and npm. The demo binds to loopback and uses synthetic data. Never use production keys or logs for development.

- `hive/` contains the API, database and notification workers.
- `sensor/` contains the log reader, persistent queue and HTTPS client.
- `decoys/` and `sensor.compose.yaml` configure Cowrie and OpenCanary.
- `web/src/` contains the React dashboard. `web/tests/` exercises it with Playwright.

## Running tests

From the repository root, with the demo stopped if rebuilding the same frontend, run the following commands.

```sh
python3.13 -m venv .venv
. .venv/bin/activate
python -m pip install --require-hashes -r hive/requirements.txt
python -m pip install --require-hashes -r sensor/requirements.txt
python -m pip install pytest
python -m pytest -q
cd web
npm ci
npm run build
npx playwright install chromium
npm test
```

The Python suite uses local TLS endpoints, temporary databases and simulated providers. Browser tests start a separate demo on port 18420. The [sensor workflow](.github/workflows/sensor.yml) uses disposable Linux runners and loopback-only ports. Review [network isolation](docs/honeypots.md) before any VM test.

## Pull requests

Keep each change focused. Include a regression test for behavior changes and explain which checks ran. Use synthetic data for screenshots. Document new configuration, security implications and dependencies. Keep sensor traffic outbound, collect only required metadata and preserve observation-only behavior. Do not add active response, remote execution or collection of entered credentials.

Use the command at the top of `hive/requirements.txt` to refresh Python hashes after editing `requirements.in`. Commit npm lockfile changes and update third-party notices when applicable. Contributions are licensed under the [MIT license](LICENSE).

# CLAUDE.md

This file provides guidance to Claude Code (claude.ai/code) when working with code in this repository.

## What this is

ARACHNE is a local threat-intel / OSINT web app: one indicator in (IP, domain, URL, email, username, hash, ASN, CVE...), every enabled source queried in parallel, one report with a risk score, plus pivoting, a graph, Shield (attribution / ATT&CK) and exports. Pure Python 3.10+ standard library on the back end (no pip installs) and plain JS on the front end (no bundler, no npm).

The hosted website (arachne-app.site) lives in a **separate private repo, `arachne-worker`**, which builds itself from this folder. Never copy worker files into this repo or the other way round.

## Commands

```bash
python server.py                 # http://127.0.0.1:8777 (flags: --port 9000, --no-browser); start.sh / start.bat do the same
./stop.sh [port]                 # stop.bat on Windows; finds the server via data/arachne.pid

python -m unittest discover -s tests              # Python tests (offline)
python -m unittest tests.test_exposure            # one Python test file
node tests/rules.test.mjs                          # JS tests: each file runs standalone, Node 18+, no packages
node tests/accounts.test.mjs
python tools/check_i18n.py                         # every static/i18n/*.json has the same phrases and placeholders
```

Tools: `tools/build_threat_kb.py` regenerates `static/intel/threat-kb.json` (MITRE ATT&CK + MISP Galaxy); `tools/build_platforms.mjs` regenerates `static/js/platform-icons.js`.

## Architecture

- `server.py`: `http.server` with a small hand-written router (`route()`); serves `static/` and the `/api/*` JSON endpoints. Scan progress streams to the browser as Server-Sent Events. All local state is in `data/` (git-ignored): `settings.json` (incl. API keys), `cache/`, `scans/`, `arachne.pid`.
- `osint/registry.py`: modules register with the `@module(name, label, types=[...], keys=[...], provider=..., rate=..., category=..., ...)` decorator into `MODULES`. A module is `fn(entity, ctx, result)`: it fills the `Result` (status, verdict, summary fields) and adds related entities, which become pivot targets. Raise `NotFound` / `MissingKey` / `ModuleError` rather than returning errors.
- `osint/modules/*.py`: the sources, grouped by indicator type; `modules/__init__.py` imports them so they register.
- `osint/engine.py`: `ScanManager` / `Scan` run the enabled modules for each entity on a thread pool, apply per-provider rate limits (`util.LIMITER`), the disk cache (skipped for `active` modules), the noise filter (CDNs/big providers kept out of pivots) and pivot depth.
- `osint/entities.py`: indicator type detection, refanging, normalisation. `osint/settings.py`: `DEFAULTS`, `API_KEYS` list, settings persistence. `osint/sites.py`: username-check site list. `osint/util.py`: HTTP client (bundled `cacert.pem`), feeds, rate limiter.
- `static/`: the single-page UI. `js/app.js` is the main app; feature code sits in its own files (`intel.js` Shield/threat library, `rules.js` detection rules, `exposure.js`, `extract.js`, `accounts.js`, `settings.js`, `i18n.js`). `static/i18n/<lang>.json` maps English text to translations (English is the key; 11 languages incl. English).

### Things that span files

- **The worker reads this code.** `arachne-worker/build.py` imports `osint` (module metadata, `API_KEYS`, `DEFAULTS`, `SITES`, `VERSION`), embeds `static/` unchanged and merges `static/i18n/`. Its build fails if a Python module has no JS port. So any change to modules, engine/settings, server routes, UI or translations must be mirrored in `arachne-worker` in the same piece of work (port to its `src/`, then rebuild its `dist/worker.js`). See that repo's CLAUDE.md for the file mapping.
- **Versions:** `VERSION` in `osint/__init__.py` **and** the `?v=` cache-busters in `static/index.html` must match. Every release bumps semver (patch = fix, minor = feature) and adds a section to `CHANGELOG.md`. Commit messages are `vX.Y.Z: <plain description>`.
- **New UI text** must be added to every `static/i18n/*.json` (then `tools/check_i18n.py`).

## Project rules (from the owner)

- Don't push to GitHub until Luke has approved it in the thread, and show him a local test of the app first. He prefers changes going straight to `main` over pull requests.
- Run the tests before every push.
- Removed on purpose, don't re-add: Criminal IP and HackerTarget sources, Gravatar API key.
- Screenshots in `docs/` use made-up demo data only (documentation IP ranges, `.example` domains).

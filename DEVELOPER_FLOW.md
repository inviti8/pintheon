# Developer Flow

Run the Pintheon gateway locally with testnet contracts and debug logging.

## Setup

```bash
# Install uv if you don't have it
pip install uv

# Create venv and install dependencies
uv venv
uv pip install -r requirements.txt

# Copy the env template (defaults work for local dev)
cp .env.example .env
```

## Quick Start

The node reads its contract addresses from the on-chain registry when it starts, and the registry has no testnet entries since it was redeployed on 2026-12-29. Until they are recorded, a start on testnet, the default, stops with an error: put `PINTHEON_NETWORK=mainnet` in front of the commands below. Do not set up a node with a launch token that way unless you mean to spend real funds.

```bash
# Local dev — testnet, debug logging, Flask on :5000
uv run python pintheon.py --debug

# Local dev without Kubo (fake IPFS data)
uv run python pintheon.py --debug --fake-ipfs

# Just look at the admin UI: sample data, no login, no Kubo, no network
uv run python pintheon.py --preview        # then open http://127.0.0.1:5000/preview

# Without debug logging: reads .env, listens on 127.0.0.1:9999. Still the
# development server: see "Production / Container" for a node others can reach
uv run python pintheon.py
```

## Flags

| Flag | What it does |
|------|--------------|
| `--debug` | Testnet network + contracts, Flask debug mode, binds `127.0.0.1:5000`, data stored in `~/.local/share/PINTHEON` |
| `--fake-ipfs` | Uses fake IPFS data (no running Kubo node required) |
| `--preview` | Implies both of the above and serves the admin UI on sample data at `/preview` |

Flags can be combined:

```bash
uv run python pintheon.py --debug --fake-ipfs
```

## Configuration

All settings are driven by `config.py`, which reads in this order:

1. CLI flags (`--debug`, `--fake-ipfs`)
2. Environment variables
3. `.env` file
4. Defaults

### Environment Variables

| Variable | Default (debug) | Default (prod) | Purpose |
|----------|-----------------|----------------|---------|
| `PINTHEON_DEBUG` | `true` | `false` | Master debug toggle |
| `PINTHEON_FAKE_IPFS` | — | `false` | Use fake IPFS data |
| `PINTHEON_NETWORK` | `testnet` | `testnet` | Stellar network (`testnet` or `mainnet`) |
| `PINTHEON_DATA_DIR` | `~/.local/share/PINTHEON` | platformdirs | Data directory root |
| `PINTHEON_DB_PATH` | `${DATA_DIR}/db` | `${DATA_DIR}/db` | TinyDB directory |
| `PINTHEON_IPFS_PATH` | `${DATA_DIR}/ipfs` | `${DATA_DIR}/ipfs` | IPFS repo path |
| `PINTHEON_IPFS_DAEMON` | `http://127.0.0.1:5001` | `http://127.0.0.1:5001` | Kubo RPC URL |
| `PINTHEON_PORT` | `5000` | `9999` | Flask listen port |
| `PINTHEON_HOST` | `127.0.0.1` | `127.0.0.1` | Address `python pintheon.py` listens on. Leave it: that server is plain HTTP with the admin and public routes on one port, so it is for this machine only |
| `PINTHEON_ADMIN_HOSTS` | none | none | Extra names the admin interface answers to, comma separated. It always answers to `localhost`, `127.0.0.1`, `::1` and `local.pintheon.com`, and refuses every other Host |
| `PINTHEON_SITE_MAX_MB` | `4096` | `4096` | Most an uploaded website may expand to |
| `PINTHEON_SITE_MAX_FILES` | `100000` | `100000` | Most files an uploaded website may hold |
| `PINTHEON_MAX_UPLOAD_MB` | `1024` | `1024` | Largest request the app reads |

Override any setting inline:

```bash
PINTHEON_PORT=8080 uv run python pintheon.py --debug
PINTHEON_IPFS_DAEMON=http://192.168.1.50:5001 uv run python pintheon.py --debug
```

## Common Workflows

### Daily development (with Kubo running)

```bash
uv run python pintheon.py --debug
```

Requires a Kubo IPFS node running on `localhost:5001` (the Pintheon Docker container, or a local Kubo install).

### UI/frontend work (no node needed)

```bash
uv run python pintheon.py --preview
```

Open `http://127.0.0.1:5000/preview`. Every screen of the admin UI runs on sample data held in the page (`static/ui/preview.js`): no keystore, login, Kubo or network, and nothing is sent to the node. The bar at the top switches between the setup, interrupted-setup, login and dashboard screens (`/preview?view=setup` and so on). Buttons work and change the sample data until the page is reloaded.

The UI has no build step. Edit a file under `static/ui/` and reload the page.

`/preview` exists only when the flag is given on the command line. No environment variable enables it, it is refused inside a container, and it does not exist under gunicorn.

### The real flow on testnet, without the portal

```bash
uv run python dev/launch_token.py                  # prints a launch token and key for a funded testnet account
uv run python pintheon.py --fake-ipfs              # or without --fake-ipfs against a running Kubo
```

Open `/admin`, open **I have a launch token**, paste the token and key, and go through setup. This joins the testnet collective and deploys the node token for real. Set `PINTHEON_DATA_DIR` to a scratch directory to keep the test node apart from any other.

### Setup without a launch token

A launch token is optional. Leave it out and the node makes its own Stellar account, seals the secret like any other, and contacts nothing during setup. Network features start off: files, the gateway, the homepage, keys and databases work; the routes that spend from the account (`/tokenize_file`, `/send_file_token`, `/publish_file`, `/create_pin`, `/cancel_pin`) answer 409 with `code: network_off`, and the Advanced screen shows how to turn them on.

Turning them on (`POST /activate_network`) needs the account to hold at least 10 XLM. It then runs the steps setup left out: join the collective unless the account is already a member, deploy the node token, record the public address. Each step can be retried. Where the funds or the membership came from does not matter to the node. Dashboard data carries `network_features` (`on` or `off`) and `xlm_required`.

### Starting again after losing the keystore

"Lost your keystore?" on the login page calls `/admin/reset`. It needs no login, because there is none to be had: the request must come by one of this machine's own names, carry a token made from the login page, and give the node's name. It is refused while someone is logged in. The records (`db/`, `databases/`, `custom_homepage/`, `well-known/`) move to `set-aside/<date-time>/` in the data directory, with a `README.txt` saying how to put them back, and a new empty node starts in the same process. If any step fails the old node is left as it was; it needs the network, like any start.

Files stay in IPFS and keep their addresses. The old node's directories move to `/.set-aside/<date-time>` in MFS, which is never listed.

### Switched off in this release

OPUS and the pinning service are not part of this release. Their code stays, behind two class attributes of `PintheonMachine`: `OPUS_ENABLED` and `PINNING_ENABLED`, both `False`. While off, the OPUS balance is neither read nor shown and `/send_token` refuses the OPUS token (409, `code: opus_off`); `/create_pin`, `/cancel_pin`, `/refresh_pin_status` and `/pin_service_info` answer 409 with `code: pinning_off`, and the Advanced screen has no pinning column. The pinning service may also be missing from the on-chain registry: the node starts without it, and pinning is then unavailable whatever the attribute says. Dashboard data carries `opus_available` and `pinning_available`.

Note that `--debug` skips those two on-chain steps during setup and records a fixed contract id instead; leave it off to exercise them.

### Routes that need IPFS data but not a daemon

```bash
uv run python pintheon.py --debug --fake-ipfs
```

The dashboard loads with fake IPFS stats and dummy files. Directory and delete calls still need a real daemon.

### Testing against mainnet contracts

```bash
PINTHEON_NETWORK=mainnet uv run python pintheon.py --debug
```

Still runs locally with debug logging, but uses mainnet contract IDs and Stellar horizon.

## What Debug Mode Changes

- **Network:** Forces `testnet` (override with `PINTHEON_NETWORK=mainnet`)
- **Contracts:** Testnet contract IDs (XLM, Collective, Opus, Pin Service)
- **Server:** Flask dev server with hot reload on `127.0.0.1:5000`
- **Data directory:** `~/.local/share/PINTHEON` (instead of platformdirs or container path)
- **Logging:** Debug-level output from Flask, urllib3, transitions

## What Debug Mode Does NOT Change

- Flask app structure, routes, and decorators
- Authentication (macaroon tokens, access tokens, session management): debug mode does not relax any check
- TinyDB schema and file_book structure
- Stellar contract interactions (real testnet contracts)
- Frontend behavior (`static/ui/`)

## Production / Container

A node that anyone else can reach runs gunicorn behind nginx, as the container image (the `pintheon_image_gen` repository) does:

```bash
uv run gunicorn --workers 1 --timeout 1800 --bind unix:pintheon.sock wsgi:app
```

nginx in front of it is what provides TLS and what keeps the admin interface (port 9999) apart from what visitors see (port 9998). `python pintheon.py` has neither, and is for development on your own machine.

Container environments are auto-detected (`/.dockerenv` or `APPTAINER_CONTAINER` env var). Data defaults to `/home/pintheon/data` inside containers.

## Project Structure

```
pintheon/
├── config.py                  # Configuration (CLI flags, env vars, defaults)
├── pintheon.py                # Flask app and routes
├── wsgi.py                    # Gunicorn entry point
├── pintheonMachine/
│   ├── __init__.py            # PintheonMachine class (state machine, IPFS, Stellar)
│   └── pinning_service_bindings.py
├── StellarTomlGenerator/      # Local package for stellar.toml generation
├── static/                    # Frontend assets (JS, CSS, images)
├── templates/                 # Jinja2 templates
├── components/                # HTML components
├── .env.example               # Environment variable template
├── .env                       # Local overrides (not committed)
├── requirements.txt           # Pinned dependencies
└── .venv/                     # Virtual environment (created by uv)
```

# Pintheon

Your files, your website and your data, on a computer you own.

Pintheon is a node that runs at home and serves what you put on it. Files get a permanent address on IPFS, a folder of web pages becomes your homepage, and databases that look like spreadsheets keep the records behind your pages. Everything is managed from an admin page that only answers on your own computer.

**Using Pintheon?** You don't need this repository. Download Metavinci, the desktop app that installs and runs the node, from [pintheon.com](https://pintheon.com). The [guide](https://pintheon.com/guide/what-is-pintheon.html) is there too.

This repository is the node itself, for people who want to read it, run it from source or work on it.

## What it does

- **Files:** stored in IPFS (Kubo), in directories, optionally encrypted for one recipient.
- **Homepage:** a website uploaded as a ZIP, or an HTML file already on the node.
- **Databases:** SQLite, edited as spreadsheets. A page served from the node can use one, and its owner decides column by column what visitors may see or add.
- **Apps and agents:** limited keys for programs on the same computer.
- **Network features, off until turned on:** tokens for files and public announcements on the Stellar network, paid from the node's own account.

Setting up a node needs no account, payment or launch token.

## How it fits together

| Part | Where |
|---|---|
| The node: Flask app, state machine, admin page | This repository |
| The container image: the node, nginx and Kubo | Built separately, run by Metavinci |
| Metavinci: installs and runs the image, connects the tunnel | [Downloads](https://github.com/inviti8/hvym-apps/releases) |

In the image, nginx serves the node through two doors. Port 9999 is the admin page and port 9998 is what visitors see. Visitors on the internet arrive through a tunnel that Metavinci opens outwards, so no router ports are opened. [How the whole system works](https://pintheon.com/system/overview.html).

## Run it from source

Python 3.12:

```bash
pip install uv
uv venv --python 3.12
uv pip install -r requirements.txt
```

To look at the admin page with sample data, with no login and no IPFS:

```bash
PINTHEON_NETWORK=mainnet uv run python pintheon.py --preview
# open http://127.0.0.1:5000/preview
```

To run a real node without IPFS installed:

```bash
PINTHEON_NETWORK=mainnet uv run python pintheon.py --fake-ipfs
# open http://127.0.0.1:9999/admin
```

Leave out `--fake-ipfs` to use a Kubo daemon at `127.0.0.1:5001`. In PowerShell, set the variable first: `$env:PINTHEON_NETWORK = 'mainnet'`.

- **Why `mainnet`:** the node reads its contract addresses from the Stellar network when it starts, and the registry has no testnet entries at the moment. On testnet, the default, it stops with an error. Setting up a node without a launch token spends nothing and sends nothing to the network.
- **For your own machine only:** this is a development server with no TLS, and it has the admin page and the public pages on one port. Don't expose it.

[DEVELOPER_FLOW.md](DEVELOPER_FLOW.md) covers flags, settings, debug mode and running behind gunicorn and nginx. [docs/NODE_DATABASES.md](docs/NODE_DATABASES.md) is the design of the databases.

## Tests

```bash
uv pip install pytest
uv run python -m pytest tests
```

They need no network, IPFS or funds.

## Where data is kept

`PINTHEON_DATA_DIR` sets the folder. Without it, the node uses your system's usual place for application data, or `/home/pintheon/data` in a container.

Setup gives you a keystore file. That file and its password are the only way to log in, and they unlock the node's secrets, so keep a copy of both somewhere safe.

## Security

The admin page refuses requests that don't arrive under the computer's own names. Each request it accepts is signed and works once. The node's Stellar secret is sealed with a key that comes from your keystore. More in the [security model](https://pintheon.com/system/security.html).

## Licence

Pintheon is source-available under the [Business Source License 1.1](LICENSE); it is not open source yet. You may use it for development, testing, education, research and personal non-commercial purposes, and members of the HEAVYMETA cooperative may use it for any purpose under their membership agreement. On 9 March 2029 it changes to the GNU AGPL v3.0. The [LICENSE](LICENSE) file is what counts.

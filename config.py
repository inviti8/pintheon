"""
Pintheon Configuration

Single source of truth for all environment-dependent settings.
Reads from: CLI flags → environment variables → .env file → defaults.

Usage:
    uv run python pintheon.py --debug              # testnet, debug logging, port 5000
    uv run python pintheon.py --debug --fake-ipfs  # same + fake IPFS data
    uv run python pintheon.py --preview            # the admin UI on sample data, at /preview
    uv run python pintheon.py                      # production defaults from .env
"""

import logging
import os
import sys

# --- CLI flags (parsed before anything else, stripped from sys.argv) ---
if '--fake-ipfs' in sys.argv:
    os.environ['PINTHEON_FAKE_IPFS'] = 'true'
    sys.argv.remove('--fake-ipfs')

# Preview serves the admin UI on sample data at /preview. It can only be asked
# for on the command line: no environment variable or .env entry turns it on.
_PREVIEW_REQUESTED = '--preview' in sys.argv
if _PREVIEW_REQUESTED:
    sys.argv.remove('--preview')
    os.environ['PINTHEON_DEBUG'] = 'true'
    os.environ['PINTHEON_FAKE_IPFS'] = 'true'
    os.environ.setdefault('PINTHEON_NETWORK', 'testnet')

if '--debug' in sys.argv:
    os.environ['PINTHEON_DEBUG'] = 'true'
    os.environ.setdefault('PINTHEON_NETWORK', 'testnet')
    sys.argv.remove('--debug')

# Load .env file if present (does not override existing env vars)
try:
    from dotenv import load_dotenv
    load_dotenv()
except ImportError:
    pass

# --- Core flags ---
DEBUG = os.getenv('PINTHEON_DEBUG', 'false').lower() == 'true'
FAKE_IPFS = os.getenv('PINTHEON_FAKE_IPFS', 'false').lower() == 'true'
NETWORK = os.getenv('PINTHEON_NETWORK', 'testnet')
# Stamped into the container image at build time; absent in older images and
# when running from source.
VERSION = os.getenv('PINTHEON_VERSION') or 'unknown'

IN_CONTAINER = os.path.exists('/.dockerenv') or bool(os.environ.get('APPTAINER_CONTAINER'))
PREVIEW = _PREVIEW_REQUESTED and not IN_CONTAINER


# --- Data directory resolution ---
def _resolve_data_dir():
    """Resolve the data directory: env var > debug path > container path > platformdirs."""
    env = os.environ.get('PINTHEON_DATA_DIR')
    if env:
        return env
    if DEBUG:
        return os.path.expanduser('~/.local/share/PINTHEON')
    if IN_CONTAINER:
        container_path = '/home/pintheon/data'
        try:
            os.makedirs(container_path, exist_ok=True)
            return container_path
        except (OSError, PermissionError):
            pass
    try:
        from platformdirs import PlatformDirs
        return PlatformDirs('PINTHEON', ensure_exists=True).user_data_dir
    except ImportError:
        fallback = os.path.expanduser('~/.local/share/PINTHEON')
        os.makedirs(fallback, exist_ok=True)
        return fallback


DATA_DIR = _resolve_data_dir()
IPFS_PATH = os.environ.get('PINTHEON_IPFS_PATH', os.path.join(DATA_DIR, 'ipfs'))
DB_PATH = os.environ.get('PINTHEON_DB_PATH', os.path.join(DATA_DIR, 'db'))
CUSTOM_HOMEPAGE_PATH = os.path.join(DATA_DIR, 'custom_homepage')

IPFS_DAEMON = os.getenv('PINTHEON_IPFS_DAEMON', 'http://127.0.0.1:5001')
PORT = int(os.getenv('PINTHEON_PORT', '5000' if DEBUG else '9999'))
# 'python pintheon.py' is Flask's own server: plain HTTP, with the admin and
# public routes on one port. That is for this machine only. A node people can
# reach runs gunicorn behind nginx, which never uses this address.
HOST = os.getenv('PINTHEON_HOST', '127.0.0.1')


# Names the admin interface answers to, besides this machine's own. Anything
# else in the Host header is refused, which is what stops a web page that
# points its own domain at 127.0.0.1 from talking to the admin port.
ADMIN_HOSTS = {h.strip().lower() for h in os.getenv('PINTHEON_ADMIN_HOSTS', '').split(',') if h.strip()}
# The most an uploaded website may expand to, and the most files it may hold.
# Generous, because exported canvases are thousands of image tiles; the point
# is only to stop an archive built to fill the disk.
SITE_MAX_MB = int(os.getenv('PINTHEON_SITE_MAX_MB', '4096'))
SITE_MAX_FILES = int(os.getenv('PINTHEON_SITE_MAX_FILES', '100000'))
# The largest request the app reads, in megabytes.
MAX_UPLOAD_MB = int(os.getenv('PINTHEON_MAX_UPLOAD_MB', '1024'))


# --- Ensure directories exist ---
# The IPFS repository belongs to Kubo, which creates it; Pintheon only talks to
# the daemon over HTTP and never touches the repository itself.
for _d in [DATA_DIR, DB_PATH, CUSTOM_HOMEPAGE_PATH]:
    try:
        os.makedirs(_d, exist_ok=True)
    except (OSError, PermissionError) as _e:
        print(f"Warning: Could not create directory {_d}: {_e}")


# --- Startup log ---
if DEBUG:
    logging.basicConfig(level=logging.DEBUG)
    logging.getLogger(__name__).warning(
        'DEBUG MODE — network=%s, fake_ipfs=%s, port=%d, data=%s',
        NETWORK, FAKE_IPFS, PORT, DATA_DIR,
    )

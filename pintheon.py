import os
import requests
import zipfile
import tempfile
from flask import Flask, render_template, request, session, abort, redirect, jsonify, url_for, send_file, make_response, send_from_directory
from flask_cors import cross_origin
import hmac
from werkzeug.exceptions import BadRequest, Unauthorized, Forbidden, NotFound, HTTPException
from pymacaroons import Macaroon, Verifier
from tinydb import TinyDB, Query
import config
from StellarTomlGenerator import StellarTomlGenerator
from pintheonMachine import PintheonMachine, NodeSetupError
from pymacaroons import Macaroon, Verifier, MACAROON_V1, MACAROON_V2
from functools import wraps
import mimetypes
import shutil
import threading
import toml
from flask_limiter import Limiter
import sqlite3
import base64
import hashlib
import secrets
import time
from datetime import datetime, timezone
from urllib.parse import urlparse
import json
import re
from nodedata import DataStore, DataError
from nodedata.set_aside import SetAside
from nodedata.registry import Registry, allows_files, allows_database, database_level, HOMEPAGE
from nodemail import Mail, MailError, LinkError, WrongKey
from flask_limiter.util import get_remote_address

app = Flask(__name__)
app.secret_key = os.urandom(24)

def _client_address():
    """Who to count a request against. Behind nginx the app is reached over a
    unix socket and has no peer address; nginx then sets X-Real-IP itself, so
    it is only trusted in that case (a direct client could forge it)."""
    if request.remote_addr:
        return request.remote_addr
    return request.headers.get('X-Real-IP') or '127.0.0.1'

# Initialize rate limiter
limiter = Limiter(
    app=app,
    key_func=_client_address,
    default_limits=["5000 per day", "500 per hour"],
    storage_uri="memory://",
)
MEGABYTE = (2 ** 10) ** 2
app.config['MAX_CONTENT_LENGTH'] = (config.MAX_UPLOAD_MB + 1) * MEGABYTE
app.config['MAX_FORM_MEMORY_SIZE'] = 200 * MEGABYTE

# No app-wide CORS: session routes are same-origin only. The access-token API
# routes opt in individually with @cross_origin().

SCRIPT_DIR = os.path.abspath( os.path.dirname( __file__ ) )

# Paths derived from config.py (which handles env vars, CLI flags, .env file)
STATIC_PATH = os.path.join(SCRIPT_DIR, "static")
DB_PATH = os.path.join(config.DB_PATH, "enc_db.json")
CUSTOM_HOMEPAGE_PATH = config.CUSTOM_HOMEPAGE_PATH

TOML_PATH = os.path.join(config.DATA_DIR, 'well-known')
DATABASES_PATH = os.path.join(config.DATA_DIR, 'databases')

def _start_machine():
    machine = PintheonMachine(
        static_path=STATIC_PATH,
        db_path=DB_PATH,
        ipfs_daemon=config.IPFS_DAEMON,
        toml_gen=StellarTomlGenerator,
        toml_path=TOML_PATH,
        testnet=(config.NETWORK == 'testnet'),
        debug=config.DEBUG,
        fake_ipfs=config.FAKE_IPFS,
    )
    if machine.state == None or machine.state == 'spawned':
        machine.initialize()
    return machine

PINTHEON = _start_machine()

# The owner's own records: one SQLite file per database, beside the node's data.
DATA = DataStore(DATABASES_PATH)
# Keys for apps and agents, and which page uses which database.
REGISTRY = Registry(os.path.join(DATABASES_PATH, 'registry.sqlite'))

##UTILITIES###

SESSION_BROWSER_COOKIE = 'pintheon_session_browser'

def _is_session_browser():
    """True if this request comes from the browser that authorized the session."""
    expected = PINTHEON.session_client_id
    presented = request.cookies.get(SESSION_BROWSER_COOKIE)
    if not expected or not presented:
        return False
    return hmac.compare_digest(presented, expected)

def _payload_valid(fields, data):
   result = True
   for field in fields:
      if field not in data:
         result = False
         break

   return result

def require_fields(fields, source='json'):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            print(f"DEBUG: require_fields decorator called for {f.__name__}")
            print(f"DEBUG: fields: {fields}, source: {source}")
            if source == 'json':
                data = request.get_json()
                print(f"DEBUG: JSON data keys: {list(data.keys()) if data else 'None'}")
                if not _payload_valid(fields, data):
                    print(f"DEBUG: Missing fields in JSON data")
                    abort(400)
                return f(*args, **kwargs)
            elif source == 'form':
                print(f"DEBUG: Form data keys: {list(request.form.keys())}")
                for field in fields:
                    if field not in request.form:
                        print(f"DEBUG: Missing field in form: {field}")
                        return "Missing or empty value for field: {}".format(field), 400
                return f(*args, **kwargs)
            else:
                print(f"DEBUG: Invalid source: {source}")
                abort(400)
        return wrapper
    return decorator

def require_session_state(state='idle', active=True):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            print(f"DEBUG: require_session_state decorator called for {f.__name__}")
            print(f"DEBUG: required state: {state}, current state: {PINTHEON.state}")
            print(f"DEBUG: active required: {active}, session_active: {PINTHEON.session_active}")
            if active and PINTHEON.session_expired():
                print(f"DEBUG: Session expired")
                PINTHEON.expire_session()
                raise Unauthorized()
            if active and not PINTHEON.session_active:
                print(f"DEBUG: Session not active")
                abort(403)
            if state and not PINTHEON.state == state:
                print(f"DEBUG: State mismatch - required: {state}, current: {PINTHEON.state}")
                abort(403)
            return f(*args, **kwargs)
        return wrapper
    return decorator

def require_token_verification(pub_field, token_field, source='json'):
    def decorator(f):
        @wraps(f)
        def wrapper(*args, **kwargs):
            print(f"DEBUG: require_token_verification decorator called for {f.__name__}")
            #print(f"DEBUG: pub_field: {pub_field}, token_field: {token_field}, source: {source}")
            if source == 'json':
                data = request.get_json()
                #print(f"DEBUG: JSON data for verification: {data}")
                if not PINTHEON.verify_request(data[pub_field], data[token_field]):
                    #print(f"DEBUG: Token verification failed for JSON")
                    raise Unauthorized()
            elif source == 'form':
                #print(f"DEBUG: Form data for verification: pub={request.form.get(pub_field)}, token={request.form.get(token_field)}")
                if not PINTHEON.verify_request(request.form[pub_field], request.form[token_field]):
                    #print(f"DEBUG: Token verification failed for form")
                    raise Unauthorized()
            else:
                print(f"DEBUG: Invalid source for token verification: {source}")
                abort(400)
            return f(*args, **kwargs)
        return wrapper
    return decorator

ADMIN_HOSTS = {'localhost', '127.0.0.1', '::1', 'local.pintheon.com'} | config.ADMIN_HOSTS


def _host_name(value):
    """The name in a Host header: lower case, without the port."""
    value = (value or '').strip().lower()
    if value.startswith('['):
        return value[1:].split(']')[0]
    return value.rsplit(':', 1)[0] if value.count(':') == 1 else value


def _admin_host_refused():
    """True unless the request names this machine. The admin interface answers
    to a short list of names, not to everything except the public one."""
    names = [_host_name(request.headers.get('Host'))]
    forwarded = request.headers.get('X-Forwarded-Host')
    if forwarded:
        names.append(_host_name(forwarded.split(',')[0]))
    return any(name not in ADMIN_HOSTS for name in names)


def require_network_features(f):
    """For what is paid from the node's account on the network. A node set up
    without a launch token has that turned off until its owner turns it on."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if PINTHEON.network_features != 'on':
            return jsonify({'error': 'Network features are off for this node. Turn them on under Advanced.', 'code': 'network_off', 'success': False}), 409
        return f(*args, **kwargs)
    return decorated_function

def require_pinning(f):
    """The pinning service is not part of this release, and may not be
    registered on the network at all."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not PINTHEON.pinning_available:
            return jsonify({'error': 'The pinning service is not available in this release.', 'code': 'pinning_off', 'success': False}), 409
        return f(*args, **kwargs)
    return decorated_function

def require_local_access(f):
    """Refuse a request that did not come by one of this machine's own names."""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if _admin_host_refused():
            raise Forbidden()
        return f(*args, **kwargs)
    return decorated_function

def _handle_upload(required, request, is_logo=False, is_bg_img=False, encrypted=False, return_file_info=False, mfs_directory=None):
    if 'file' not in request.files:
        return "No file uploaded", 400

    file = request.files['file']
    print(file)
    print(file.filename)
    print(file.mimetype)


    for field in required:
        if field not in request.form:
            return "Missing or empty value for field: {}".format(field), 400

    # The name comes from the uploader and ends up in a directory path: keep
    # only its last component.
    file_name = os.path.basename((file.filename or '').replace('\\', '/'))
    if file_name in ('', '.', '..'):
        return "Invalid file name", 400

    file_type = file.mimetype
    receiver_pub = None
    if encrypted == 'true' and 'receiver_pub' not in request.form:
        return "Missing required field 'receiver_pub' for encrypted upload", 400

    # The upload is passed to IPFS as it is read, never held in memory whole:
    # Flask has already put anything large in a temporary file on disk.
    with tempfile.TemporaryDirectory() as work_dir:
        source = file.stream
        if encrypted == 'true':
            receiver_pub = request.form['receiver_pub']
            source = open(PINTHEON.stellar_shared_archive(file, receiver_pub, work_dir), 'rb')
            file_name = f"{file_name}.7z"
            file_type = 'application/x-7z-compressed'
        try:
            ipfs_response = PINTHEON.add_file_to_ipfs(file_name=file_name, file_type=file_type, file_data=source, is_logo=is_logo, is_bg_img=is_bg_img, encrypted=encrypted, receiver_pub=receiver_pub, return_file_info=return_file_info, mfs_directory=mfs_directory)
        finally:
            if source is not file.stream:
                source.close()

    print('%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%')
    print('%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%')
    print(ipfs_response)
    print('%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%')
    print('%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%%')

    if ipfs_response == None:
        return jsonify({'error': 'File not added'}), 400
    else:
        return ipfs_response
    
def _refuse(message, status):
    abort(make_response(jsonify({'error': message}), status))


def _presented_key(allow_query=False, allow_form=True):
    """The key sent with this request, if it is a working one. Apps send it as
    'Authorization: Bearer pk_...' or in the form field access_token."""
    header = request.headers.get('Authorization', '')
    secret = header[7:].strip() if header.startswith('Bearer ') else None
    if not secret and allow_form:
        secret = request.form.get('access_token')
    if not secret and allow_query:
        secret = request.args.get('token')
    return REGISTRY.check(secret)


def _file_key_refusal(need, allow_query=False):
    """None if the request carries a key that may read or write files,
    otherwise the answer to send back."""
    key = _presented_key(allow_query)
    if key is None:
        return jsonify({'error': 'A valid key is needed.'}), 401
    if not allows_files(key, need):
        return jsonify({'error': 'This key is not allowed to do that.'}), 403
    return None


def _key_for_files(need):
    refusal = _file_key_refusal(need)
    if refusal is not None:
        abort(make_response(*refusal))


def _session_form_authorized():
    """Session check for routes that also accept an access token.

    Mirrors require_session_state + require_token_verification for form posts.
    """
    if 'token' not in request.form or 'client_pub' not in request.form:
        return False
    if PINTHEON.session_expired():
        PINTHEON.expire_session()
        return False
    if not PINTHEON.session_active or PINTHEON.state != 'idle':
        return False
    return PINTHEON.verify_request(request.form['client_pub'], request.form['token'])

def _safe_relative_path(name):
    """Normalise an uploaded relative path; None if it tries to leave its folder."""
    name = (name or '').replace('\\', '/')
    parts = [p for p in name.split('/') if p not in ('', '.')]
    if not parts or any(p == '..' or ':' in p for p in parts):
        return None
    return os.path.join(*parts)

def _transaction_response(result, failure_message):
    """Dashboard payload for the outcome of a contract call.

    The machine reports either a transaction record ({'successful': ...}) or a
    wrapper ({'success': ..., 'tx' | 'error': ...}); both are reported the same
    way: 'success' is true only if the transaction is confirmed.
    """
    data = PINTHEON.get_dashboard_data() or {}
    record = result.get('tx', result) if isinstance(result, dict) else result
    ok = isinstance(result, dict) and result.get('success', True) is not False
    if isinstance(record, dict) and 'successful' in record:
        ok = ok and bool(record['successful'])

    data['transaction_data'] = record
    data['success'] = ok
    if ok:
        return jsonify(data)

    error = record.get('error') if isinstance(record, dict) else None
    if error is None and isinstance(result, dict):
        error = result.get('error')
    data['error'] = str(error) if error else failure_message
    return jsonify(data), 400

def _get_file_cid(file, files):
    cid = None
    if files != None:
        file_list = files
        for dat in file_list:
            if dat['Name'] == file.filename and dat['Type'] == file.mimetype:
                cid = dat['CID']
                break

    return cid

def _get_mime_type(filename):
    """Get MIME type for a file"""
    mime_type, _ = mimetypes.guess_type(filename)
    return mime_type or 'application/octet-stream'

def _ensure_protocol(url, default_protocol='https'):
    """Ensure URL has the correct protocol. If no protocol is present, add the default."""
    if url and not url.startswith(('http://', 'https://')):
        return f"{default_protocol}://{url}"
    return url

def _custom_homepage_exists():
    """Check if a custom homepage exists"""
    index_files = ['index.html', 'index.htm', 'index.php']
    
    # Check in root directory first
    for filename in index_files:
        if os.path.exists(os.path.join(CUSTOM_HOMEPAGE_PATH, filename)):
            return True
    
    # Check in subdirectories
    for root, dirs, files in os.walk(CUSTOM_HOMEPAGE_PATH):
        for filename in files:
            if filename in index_files:
                return True
    
    return False

def _get_custom_homepage_file():
    """Get the main file of the custom homepage"""
    index_files = ['index.html', 'index.htm', 'index.php']
    
    # Check in root directory first
    for filename in index_files:
        filepath = os.path.join(CUSTOM_HOMEPAGE_PATH, filename)
        if os.path.exists(filepath):
            return filename
    
    # Check in subdirectories
    for root, dirs, files in os.walk(CUSTOM_HOMEPAGE_PATH):
        for filename in files:
            if filename in index_files:
                # Return the relative path from CUSTOM_HOMEPAGE_PATH
                rel_path = os.path.relpath(os.path.join(root, filename), CUSTOM_HOMEPAGE_PATH)
                return rel_path
    
    return None

def _is_safe_zip_member(member_name, target_dir):
    """Check if a ZIP member path is safe (no path traversal)"""
    # Normalize the target directory
    target_dir = os.path.abspath(target_dir)
    # Get the absolute path of where this member would be extracted
    member_path = os.path.abspath(os.path.join(target_dir, member_name))
    # Check if the member path starts with the target directory
    return member_path.startswith(target_dir + os.sep) or member_path == target_dir

SITE_MAX_BYTES = config.SITE_MAX_MB * MEGABYTE
SITE_MAX_FILES = config.SITE_MAX_FILES
# Room left on the disk after a website is unpacked.
SITE_SPARE_BYTES = 500 * MEGABYTE


def _disk_free(path):
    return shutil.disk_usage(path).free


def _extract_zip_to_homepage(zip_file):
    """Replace the uploaded website with the contents of a ZIP file. The
    archive is checked whole before the site in place is touched."""
    try:
        with zipfile.ZipFile(zip_file, 'r') as zip_ref:
            members = zip_ref.infolist()
            # What an archive says it expands to is the most it can write:
            # extraction stops at that size.
            expanded = sum(member.file_size for member in members)
            if len(members) > SITE_MAX_FILES or expanded > SITE_MAX_BYTES:
                print("Refusing a website archive that expands beyond the limit")
                return False
            if expanded + SITE_SPARE_BYTES > _disk_free(os.path.dirname(CUSTOM_HOMEPAGE_PATH) or '.'):
                print("Refusing a website archive: not enough room on the disk")
                return False
            if not all(_is_safe_zip_member(member.filename, CUSTOM_HOMEPAGE_PATH) for member in members):
                print("Refusing a website archive with a path outside the site")
                return False

            if os.path.exists(CUSTOM_HOMEPAGE_PATH):
                shutil.rmtree(CUSTOM_HOMEPAGE_PATH)
            os.makedirs(CUSTOM_HOMEPAGE_PATH, exist_ok=True)
            for member in members:
                zip_ref.extract(member, CUSTOM_HOMEPAGE_PATH)
        return True
    except Exception as e:
        print(f"Error extracting ZIP file: {e}")
        return False



##ERROR HANDLING##
class Forbidden(HTTPException):
    code = 403
    description = 'You do not have the permission to perform this action'

class Unauthorized(HTTPException):
    code = 401
    description = 'Invalid Credentials'

def _on_failure_error():
    pass  # Removed global session end

@app.errorhandler(401)
def unauthorized_access(e):
    # _on_failure_error()  # No longer ends session
    return 'Access Denied', 401

@app.errorhandler(Forbidden)
def handle_forbidden(e):
    # _on_failure_error()  # No longer ends session
    return 'Permission Denied', 403

@app.errorhandler(500)
def unauthorized_access(e):
    # _on_failure_error()  # No longer ends session
    return 'Server Error', 500

##ROUTES## 

@app.errorhandler(429)
def too_many_requests(e):
    return jsonify({'error': 'Too many requests. Try again later.'}), 429

@app.errorhandler(requests.exceptions.ConnectionError)
def dependency_unreachable(e):
    # The IPFS daemon or the network did not answer: say so instead of a bare 500.
    print(f'Dependency unreachable: {e}')
    return jsonify({'error': 'A service this node depends on is not responding. Try again shortly.', 'success': False}), 503

@app.route('/')
def root():
    """Root route - serve custom homepage if exists, otherwise return 403"""
    print(f"\n=== Debug: Root Route ===")
    print(f"PINTHEON.homepage_type: {PINTHEON.homepage_type}")
    print(f"CUSTOM_HOMEPAGE_PATH: {CUSTOM_HOMEPAGE_PATH}")
    print(f"Directory exists: {os.path.exists(CUSTOM_HOMEPAGE_PATH)}")
    
    if os.path.exists(CUSTOM_HOMEPAGE_PATH):
        print(f"Contents of {CUSTOM_HOMEPAGE_PATH}: {os.listdir(CUSTOM_HOMEPAGE_PATH)}")
    
    # Handle numeric homepage_type (2 means 'upload')
    if str(PINTHEON.homepage_type) in ['upload', '2']:
        print("Homepage type is 'upload'")
        if _custom_homepage_exists():
            print("Custom homepage exists")
            index_file = _get_custom_homepage_file()
            print(f"Found index file: {index_file}")
            
            # If the index file is in a subdirectory, we need to handle it properly
            if '/' in index_file:
                # Index file is in a subdirectory, serve it from the subdirectory
                subdir = os.path.dirname(index_file)
                filename = os.path.basename(index_file)
                full_path = os.path.join(CUSTOM_HOMEPAGE_PATH, subdir, filename)
                print(f"Serving from subdirectory. Full path: {full_path}")
                print(f"File exists: {os.path.exists(full_path)}")
                return send_from_directory(os.path.join(CUSTOM_HOMEPAGE_PATH, subdir), filename)
            else:
                # Index file is in the root directory
                full_path = os.path.join(CUSTOM_HOMEPAGE_PATH, index_file)
                print(f"Serving from root. Full path: {full_path}")
                print(f"File exists: {os.path.exists(full_path)}")
                return send_from_directory(CUSTOM_HOMEPAGE_PATH, index_file)
        else:
            print("Custom homepage does not exist")
    
    # Handle numeric homepage_type (1 means 'ipfs-hash')
    homepage_type = str(PINTHEON.homepage_type).lower()
    if (homepage_type == '1' or homepage_type == 'ipfs-hash') and PINTHEON.homepage_hash != 'none' and PINTHEON.file_hash_exists(PINTHEON.homepage_hash, 'text/html'):
        print(f"Using IPFS hash: {PINTHEON.homepage_hash}")
        # A visitor is already at the public address, whatever name they
        # reached it by, so send them to the file at that same address. Only
        # the admin address does not serve files and needs the gateway's name.
        home = '/ipfs/' + PINTHEON.homepage_hash
        if request.host.endswith(':' + str(PINTHEON.port)) and (PINTHEON.gateway_host or PINTHEON.url_host):
            home = _ensure_protocol(PINTHEON.gateway_host or PINTHEON.url_host) + home
        return redirect(home)
    
    # Try to serve from custom_homepage directory if it exists
    if os.path.exists(CUSTOM_HOMEPAGE_PATH):
        print("Attempting to serve from custom_homepage directory")
        # Look for index files in the root of custom_homepage
        index_files = ['index.html', 'index.htm', 'index.php']
        for index_file in index_files:
            if os.path.exists(os.path.join(CUSTOM_HOMEPAGE_PATH, index_file)):
                print(f"Serving index file: {index_file}")
                return send_from_directory(CUSTOM_HOMEPAGE_PATH, index_file)
        
        # If no index file in root, try subdirectories
        for root, dirs, files in os.walk(CUSTOM_HOMEPAGE_PATH):
            for filename in files:
                if filename in index_files:
                    rel_path = os.path.relpath(root, CUSTOM_HOMEPAGE_PATH)
                    print(f"Serving index file from subdirectory: {os.path.join(rel_path, filename)}")
                    return send_from_directory(root, filename)
    
    print("No valid homepage configuration found, returning 403")
    abort(403)

@app.route('/home/', defaults={'filename': 'index.html'})
@app.route('/home/<path:filename>')
def custom_homepage_static(filename):
    """Serve static files from custom homepage directory and handle client-side routing"""
    # If the file exists, serve it
    file_path = os.path.join(CUSTOM_HOMEPAGE_PATH, filename)
    if os.path.exists(file_path) and not os.path.isdir(file_path):
        return send_from_directory(CUSTOM_HOMEPAGE_PATH, filename)
    
    # Otherwise, serve index.html and let the client-side router handle it
    return send_from_directory(CUSTOM_HOMEPAGE_PATH, 'index.html')

# The admin UI loads only its own scripts and styles: no inline script,
# nothing from other origins.
ADMIN_CSP = "; ".join([
    "default-src 'self'",
    "script-src 'self'",
    "style-src 'self'",
    "img-src 'self' data: blob: https: http:",
    "connect-src 'self'",
    "object-src 'none'",
    "base-uri 'none'",
    "form-action 'self'",
    "frame-ancestors 'none'",
])

def _theme_name():
    try:
        return PINTHEON.themes[int(PINTHEON.theme)]
    except (AttributeError, IndexError, TypeError, ValueError):
        return 'default'

def _admin_page(page, session_data, preview=False):
    boot = {
        'page': page,
        'theme': _theme_name(),
        'preview': preview,
        'logo': url_for('static', filename='pintheon_logo.png'),
        'wallet_qr': url_for('static', filename='stellar_wallet_qr.png'),
        'network': config.NETWORK,
        'version': config.VERSION,
        # In the preview the Mail section is shown on sample data.
        'mail': MAIL is not None or preview,
        'session': {
            'pub': session_data['pub'],
            'generator_pub': session_data['generator_pub'],
            'time': str(session_data['time']),
            'nonce': session_data['nonce'],
        },
    }
    response = make_response(render_template('admin.html', boot=boot))
    response.headers['Content-Security-Policy'] = ADMIN_CSP
    response.headers['X-Content-Type-Options'] = 'nosniff'
    response.headers['Referrer-Policy'] = 'no-referrer'
    response.headers['Cache-Control'] = 'no-store'
    return response

@app.route('/admin')
def admin():
    if _admin_host_refused():
        raise Forbidden()
    print('-----------------------------------')
    print(PINTHEON.state)
    print(PINTHEON.soroban_online())
    print('-----------------------------------')

    # Keep a logo the owner chose; anything else (nothing yet, or the file path
    # older setups stored) falls back to the built-in one.
    if not str(PINTHEON.logo_url or '').startswith(('http://', 'https://', '/static/')):
        PINTHEON.logo_url = url_for('static', filename='pintheon_logo.png')
    PINTHEON.stellar_logo_url = url_for('static', filename='stellar_logo.png')
    stellar_light_logo = url_for('static', filename='stellar_logo_light.png')
    stellar_dark_logo = url_for('static', filename='stellar_logo_dark.png')

    if PINTHEON.stellar_logo == None:
      PINTHEON.stellar_set_logos(stellar_light_logo, stellar_dark_logo)
    PINTHEON.stellar_wallet_qr = url_for('static', filename='stellar_wallet_qr.png')
    PINTHEON.opus_logo = url_for('static', filename='opus.png')
    PINTHEON.boros_logo = url_for('static', filename='boros.png')

    if PINTHEON.session_expired():
        PINTHEON.expire_session()

    pub = PINTHEON.session_pub
    # A login form that is already open keeps working: loading the page again,
    # by the owner or by anyone else, does not replace the session it was given.
    if not PINTHEON.logged_in and not PINTHEON.pending_session_fresh():
        pub = PINTHEON.new_session()

    page = PINTHEON.active_page
    # A live session belongs to one browser. Anyone else gets the login page;
    # authenticating with the keystore there takes the session over.
    if PINTHEON.state == 'idle' and PINTHEON.logged_in and not _is_session_browser():
        page = 'authorize'
    session_data = { 'pub': pub, 'generator_pub': PINTHEON.node_pub, 'time': PINTHEON.session_ends, 'nonce': PINTHEON.session_nonce }
    return _admin_page(page, session_data)

PREVIEW_VIEWS = {'setup': 'new_node', 'interrupted': 'establish', 'login': 'authorize', 'dashboard': 'dashboard'}

@app.route('/preview')
def preview():
    """The admin UI on sample data, for working on the front end.

    Nothing here reads or changes the node: the page is told to answer its own
    requests from a fixture. Only served when started with --preview.
    """
    if not config.PREVIEW:
        abort(404)
    page = PREVIEW_VIEWS.get(request.args.get('view'), 'dashboard')
    return _admin_page(page, {'pub': '', 'generator_pub': '', 'time': '', 'nonce': ''}, preview=True)

@app.route('/.well-known/stellar.toml')
def stellar_toml():
    toml_file = PINTHEON.stellar_toml_file()
    if not os.path.exists(toml_file):
        abort(404)
    response = make_response(send_file(toml_file, mimetype='text/plain'))
    response.headers['Access-Control-Allow-Origin'] = '*'
    response.headers['Content-Type'] = 'text/plain; charset=utf-8'
    return response

@app.route('/update_stellar_toml', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
def update_stellar_toml():
    custom_path = PINTHEON.stellar_toml_file()
    
    # Handle file upload
    if 'file' not in request.files:
        return jsonify({'error': 'No file part'}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No selected file'}), 400
    
    if file and file.filename.endswith('.toml'):
        try:
            # Validate TOML
            content = file.read().decode('utf-8')
            toml.loads(content)  # Will raise exception if invalid
            
            # Save the file
            os.makedirs(os.path.dirname(custom_path), exist_ok=True)
            with open(custom_path, 'w') as f:
                f.write(content)
            # Reload so the node's network and account are re-applied to the upload
            PINTHEON.stellar_toml = PINTHEON.load_stellar_toml()
            
            return jsonify({'success': True, 'message': 'stellar.toml updated'})
        except Exception as e:
            return jsonify({'error': f'Invalid TOML file: {str(e)}'}), 400
    else:
        return jsonify({'error': 'Invalid file type. Please upload a .toml file'}), 400

@app.route('/top_up_stellar')
def top_up_stellar():
   PINTHEON.stellar_wallet_qr = url_for('static', filename='stellar_wallet_qr.png')
   response = make_response(render_template('top_up.html', qr=PINTHEON.stellar_wallet_qr, theme=_theme_name()))
   response.headers['Content-Security-Policy'] = ADMIN_CSP
   return response

@app.route('/end_session', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub'], source='json')
@require_session_state(active=True)
@require_token_verification('client_pub', 'token', source='json')
def end_session():
    data = request.get_json()
    PINTHEON.end_session()
    return jsonify({'authorized': False}), 200
   
# Deliberately not bound to the session client: this is the only way out of a
# half-finished setup after a page reload has discarded the client's keys. It
# only acts while 'establishing' and only discards that unfinished setup.
@app.route('/reset_init', methods=['POST'])
@limiter.limit("10 per minute")
@require_local_access
def reset_init():
     if PINTHEON.state == 'establishing':
          PINTHEON.init_reset()
          PINTHEON.end_session()
          admin()
        
     return jsonify({'authorized': False}), 200

_node_reset_lock = threading.Lock()

def _start_over():
    """Set this node aside and put a new, empty one in its place. Either all
    of it happens or none: on any failure the old node is as it was."""
    global PINTHEON, DATA, REGISTRY
    old = PINTHEON
    address, _ = old.account_summary()
    if MAIL is not None:
        MAIL.lock()                         # the bridge forgets the key
    aside = SetAside(config.DATA_DIR)
    # The node's own records go last: if the process dies part way, what is
    # left is still the old node and its login, not a new one showing old data.
    aside.move([
        (DATABASES_PATH, 'databases'),
        (CUSTOM_HOMEPAGE_PATH, 'custom_homepage'),
        (TOML_PATH, 'well-known'),
        (MAIL_PATH, 'mail'),
        (os.path.join(config.DB_PATH, 'pintheon.ini'), os.path.join('db', 'pintheon.ini')),
        (DB_PATH, os.path.join('db', 'enc_db.json')),
    ])
    try:
        os.makedirs(CUSTOM_HOMEPAGE_PATH, exist_ok=True)
        aside.describe(old.node_name, address, f'{old.MFS_SET_ASIDE}/{aside.stamp}')
        # Reads the contract registry, so it fails without the network.
        fresh = _start_machine()
        if not old.set_mfs_aside(aside.stamp):
            raise RuntimeError('IPFS did not move the old directories')
    except Exception:
        aside.undo()
        raise
    PINTHEON = fresh
    DATA = DataStore(DATABASES_PATH)
    REGISTRY = Registry(os.path.join(DATABASES_PATH, 'registry.sqlite'))
    _pass_adds.clear()
    return aside.path

# For an owner who has lost the keystore, so there is no login to ask for.
# What stands in for it: the request must come by one of this machine's own
# names, carry a token made from the login page (which another website cannot
# read), and name the node. Nothing is deleted, and nothing old is shown.
# Under /admin so that the image's proxy rules already let it through.
@app.route('/admin/reset', methods=['GET'])
@limiter.limit("30 per minute")
@require_local_access
def reset_node_details():
    if PINTHEON.state != 'idle':
        return jsonify({'error': 'There is no finished node here to reset.'}), 409
    address, balance = PINTHEON.account_summary()
    return jsonify({'name': PINTHEON.node_name, 'address': address, 'balance': balance}), 200

@app.route('/admin/reset', methods=['POST'])
@limiter.limit("10 per minute")
@require_local_access
@require_fields(['token', 'client_pub', 'name'], source='json')
def reset_node():
    data = request.get_json()
    if not all(isinstance(value, str) for value in data.values()):
        abort(400)
    with _node_reset_lock:
        if PINTHEON.session_expired():
            PINTHEON.expire_session()
        if PINTHEON.state != 'idle':
            return jsonify({'error': 'There is no finished node here to reset.'}), 409
        if PINTHEON.logged_in:
            return jsonify({'error': 'Someone is logged in to this node. Log out there first.'}), 409
        if PINTHEON.session_ends is None or not PINTHEON.verify_session_token(data['client_pub'], data['token']):
            return jsonify({'error': 'This page is out of date. Reload it and try again.'}), 401
        if data['name'].strip() != (PINTHEON.node_name or '').strip():
            return jsonify({'error': "That is not this node's name."}), 400
        try:
            _start_over()
        except Exception as e:
            print(f'Reset failed: {e}')
            return jsonify({'error': 'The node could not be reset, and is as it was. Check that this computer is online and that Pintheon has finished starting, then try again.'}), 503
    return jsonify({'success': True}), 200

@app.route('/new_node', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub', 'generator_pub'], source='json')
@require_session_state(state='initialized', active=False)
@require_token_verification('client_pub', 'token', source='json')
def new_node():
    data = request.get_json()
    launch_key, launch_token = data.get('launch_key'), data.get('launch_token')

    # A launch token brings an account that is already funded and enrolled.
    # Without one the node makes its own account and starts with network
    # features off.
    seed = None
    if launch_key or launch_token:
        if not (isinstance(launch_key, str) and isinstance(launch_token, str) and launch_key and launch_token):
            return jsonify({'error': 'A launch token needs its launch key, and a launch key its token'}), 400
        verifier = PINTHEON.launch_token_verifier(launch_key, launch_token)
        if verifier.valid() != True:
            return jsonify({'error': 'Launch Token Invalid'}), 400
        seed = verifier.secret().strip()

    PINTHEON.new_node()
    PINTHEON.set_client_session_pub(data['client_pub'])
    PINTHEON.set_seed(seed)
    PINTHEON.set_client_node_pub(data['generator_pub'])
    established = PINTHEON.new()
    if established:
        return PINTHEON.establish_data(), 200
    else:
        return jsonify({'error': 'Insufficient Balance'}), 400

@app.route('/establish', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub', 'name', 'descriptor', 'meta_data', 'host'], source='json')
@require_session_state(state='establishing', active=True)
@require_token_verification('client_pub', 'token', source='json')
def establish():
    data = request.get_json()
    try:
        PINTHEON.set_node_data(data['name'], data['descriptor'], data['meta_data'], data['host'])
    except NodeSetupError as e:
        # Still 'establishing': the operator can fix the cause and try again.
        return jsonify({'error': str(e)}), 400
    PINTHEON.established()
    return PINTHEON.establish_data(), 200

@app.route('/authorize', methods=['POST'])
@limiter.limit("10 per minute")
@require_local_access
@require_fields(['token', 'client_pub', 'auth_token', 'generator_pub', 'vault_key'], source='json')
def authorize():
    data = request.get_json()
    if not all(isinstance(value, str) for value in data.values()):
        abort(400)
    if not PINTHEON.state == 'idle':
        abort(403)
    if PINTHEON.session_expired():
        # The page holding this login form is stale; it has to be reloaded.
        PINTHEON.expire_session()
        raise Unauthorized()
    # The session token is checked unbound here on purpose: the keystore proof
    # (verify_generator) is what authenticates, and it lets the owner log in
    # from a new browser, replacing whichever client held the session before.
    if not PINTHEON.token_not_expired(data['client_pub'], data['token']) or not PINTHEON.verify_session_token(data['client_pub'], data['token']) or not PINTHEON.verify_generator(data['generator_pub'], data['auth_token']):
        raise Unauthorized()
    # The keystore-derived key opens the node's sealed secrets. It also proves
    # possession of the keystore itself, which the stored root token cannot.
    if not PINTHEON.unlock(data['vault_key']):
        raise Unauthorized()
    else:
        client_id = PINTHEON.bind_session_client(data['client_pub'])
        PINTHEON.authorized()
        _mail_open_after_login()
        dash_data = PINTHEON.get_dashboard_data()
        if dash_data is None:
            return jsonify({'error': 'Cannot get dash data'}), 400
        else:
            response = jsonify(dash_data)
            response.set_cookie(SESSION_BROWSER_COOKIE, client_id, httponly=True, samesite='Strict', secure=request.is_secure, path='/admin')
            return response, 200

@app.route('/authorized', methods=['POST'])
@require_local_access
@require_fields(['token', 'auth_token', 'client_pub'], source='json')
def authorized():
    data = request.get_json()
    if not all(isinstance(value, str) for value in data.values()):
        abort(400)
    if PINTHEON.session_expired():
        PINTHEON.expire_session()
        abort(403)
    if not PINTHEON.token_not_expired(data['client_pub'], data['token']) or (not PINTHEON.session_active or not PINTHEON.state == 'idle'):
        abort(403)
    elif not PINTHEON.verify_authorization(data['client_pub'], data['auth_token']):
        raise Unauthorized()
    elif not PINTHEON.verify_request(data['client_pub'], data['token']):
        # Checked last, so that only a request that is otherwise in order
        # uses up its number. A copy of an earlier request stops here.
        raise Unauthorized()
    else:
        dash_data = PINTHEON.get_dashboard_data()
        if dash_data is None:
            return jsonify({'error': 'Cannot get dash data'}), 400
        else:
            return dash_data, 200

@app.route('/deauthorize', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub'], source='json')
@require_session_state(active=True)
@require_token_verification('client_pub', 'token', source='json')
def deauthorize():
    PINTHEON.deauthorized()
    PINTHEON.end_session()
    return jsonify({'authorized': False}), 200

@app.route('/upload', methods=['POST'])
@require_local_access
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
def upload():
    required = ['token', 'client_pub']
    encrypted = request.form['encrypted']
    mfs_directory = request.form.get('directory', None)
    print('@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@')
    print(encrypted)
    print('@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@')
    return _handle_upload(required, request, False, False, encrypted, mfs_directory=mfs_directory)

@app.route('/api_upload', methods=['POST'])
@cross_origin()
@require_local_access
def api_upload():
    _key_for_files('write')
    encrypted = request.form.get('encrypted', 'false')
    mfs_directory = request.form.get('directory', None)
    return _handle_upload(required=[], request=request, is_logo=False, is_bg_img=False, encrypted=encrypted, return_file_info=True, mfs_directory=mfs_directory)

@app.route('/api_create_directory', methods=['POST'])
@cross_origin()
@require_local_access
@require_fields(['name'], source='form')
def api_create_directory():
    _key_for_files('write')

    name = request.form['name']
    if not name or name.strip() == '':
        return jsonify({'error': 'Directory name is required'}), 400

    success = PINTHEON.create_mfs_directory(name)
    if success:
        directories = PINTHEON.list_mfs_directories('/')
        return jsonify({'success': True, 'directories': directories}), 200
    else:
        return jsonify({'error': 'Failed to create directory'}), 400

@app.route('/api_list_directories', methods=['POST'])
@cross_origin()
@require_local_access
def api_list_directories():
    _key_for_files('read')

    directories = PINTHEON.list_mfs_directories('/')
    return jsonify({'directories': directories}), 200

@app.route('/api_get_directory_ipns', methods=['POST'])
@cross_origin()
@require_local_access
@require_fields(['directory'], source='form')
def api_get_directory_ipns():
    """Get the IPNS hash for a specific MFS directory."""
    _key_for_files('read')

    directory = request.form['directory']
    ipns_hash = PINTHEON.get_directory_ipns_hash(directory)
    if ipns_hash:
        return jsonify({'success': True, 'directory': directory, 'ipns_hash': ipns_hash}), 200
    else:
        return jsonify({'error': 'No IPNS key found for directory', 'directory': directory}), 404

@app.route('/api_list_ipns_keys', methods=['POST'])
@cross_origin()
@require_local_access
def api_list_ipns_keys():
    """List all IPNS keys on this node."""
    _key_for_files('read')

    keys = PINTHEON.list_ipns_keys()
    return jsonify({'keys': keys}), 200

@app.route('/api_publish_directory', methods=['POST'])
@cross_origin()
@require_local_access
@require_fields(['directory'], source='form')
def api_publish_directory():
    """Manually publish an MFS directory to IPNS.

    Accepts a key (apps) or a session token (the dashboard).
    """
    if 'access_token' in request.form or request.headers.get('Authorization'):
        _key_for_files('write')
    elif not _session_form_authorized():
        abort(403)

    directory = request.form['directory']
    result = PINTHEON._auto_publish_directory_to_ipns(directory)
    if result:
        return jsonify({
            'success': True,
            'directory': directory,
            'ipns_name': result.get('Name'),
            'ipfs_path': result.get('Value')
        }), 200
    else:
        return jsonify({'error': 'Failed to publish directory to IPNS'}), 400

@app.route('/create_directory', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub', 'name'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
def create_directory():
    name = request.form['name']
    if not name or name.strip() == '':
        return jsonify({'error': 'Directory name is required'}), 400

    success = PINTHEON.create_mfs_directory(name)
    if success:
        directories = PINTHEON.list_mfs_directories('/')
        return jsonify({'success': True, 'directories': directories}), 200
    else:
        return jsonify({'error': 'Failed to create directory'}), 400

@app.route('/list_directories', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
def list_directories():
    directories = PINTHEON.list_mfs_directories('/')
    return jsonify({'directories': directories}), 200

@app.route('/api/upload_folder', methods=['POST'])
@cross_origin()
@require_local_access
def api_upload_folder():
    _key_for_files('write')
    
    if 'files[]' not in request.files:
        return jsonify({'error': 'No files provided'}), 400
    
    files = request.files.getlist('files[]')
    if not files:
        return jsonify({'error': 'No files selected'}), 400

    with tempfile.TemporaryDirectory() as temp_dir:
        for file in files:
            if file.filename == '':
                continue
            rel_path = _safe_relative_path(file.filename)
            if rel_path is None:
                return jsonify({'error': 'Invalid file path: {}'.format(file.filename)}), 400
            file_path = os.path.join(temp_dir, rel_path)
            os.makedirs(os.path.dirname(file_path), exist_ok=True)
            file.save(file_path)
        
        result = PINTHEON.upload_folder_to_ipfs(temp_dir)
        if result:
            return jsonify({
                'success': True,
                'directory_hash': result['directory_hash'],
                'files': result['files']
            }), 200
        else:
            return jsonify({'error': 'Failed to upload folder to IPFS'}), 500

@app.route('/update_logo', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
def update_logo():
    file = request.files['file']
    cid = None
    if PINTHEON.file_name_exists(file.filename, file.mimetype):
        # Already on the node: use that copy.
        cid = _get_file_cid(file, PINTHEON.update_file_as_logo(file.filename))
    else:
        files = _handle_upload(required=['token', 'client_pub'], request=request, is_logo=True)
        # Check if _handle_upload returned an error tuple
        if isinstance(files, tuple):
            return files
        cid = _get_file_cid(file, files)
    if cid is not None:
        # Files are served by the public gateway, not the admin address.
        PINTHEON.logo_url = _ensure_protocol(PINTHEON.gateway_host or PINTHEON.url_host)+'/ipfs/'+cid
        PINTHEON.update_node_data()
    data = PINTHEON.get_dashboard_data()
    if data is None:
        return jsonify({'error': 'Cannot get dash data'}), 400
    else:
        return data, 200

@app.route('/update_gateway', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub', 'gateway'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
def update_gateway():
    host = request.form['gateway']
    previous_public_url = PINTHEON.public_url()
    PINTHEON.url_host = host
    # Recording the address on the network needs the node's account there.
    tx_result = PINTHEON.stellar_set_home_domain(host) if PINTHEON.network_features == 'on' else {'success': True, 'result': None}
    PINTHEON._derive_gateway_host()
    # The published description follows the node to its new address.
    PINTHEON.stellar_toml = PINTHEON.load_stellar_toml(stale_org_urls=[previous_public_url] if previous_public_url else [])
    if '/ipfs/' in (PINTHEON.logo_url or ''):
        cid = PINTHEON.logo_url.split('/ipfs/')[-1]
        PINTHEON.logo_url = _ensure_protocol(PINTHEON.gateway_host or PINTHEON.url_host)+'/ipfs/'+cid
    PINTHEON.update_node_data()
    data = PINTHEON.get_dashboard_data()

    if data is None:
        return jsonify({'error': 'Cannot get dash data'}), 400
    else:
        if isinstance(tx_result, dict) and not tx_result.get('success', True):
            data['transaction_data'] = None
            data['error'] = tx_result.get('error', 'home domain assignment failed')
            data['success'] = False

        # Always return the original transaction structure
        if isinstance(tx_result, dict) and 'tx' in tx_result:
            data['transaction_data'] = tx_result['tx']
        else:
            data['transaction_data'] = tx_result
        return data, 200

@app.route('/remove_file', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub', 'cid'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
def remove_file():
    ipfs_response = PINTHEON.remove_file_from_ipfs(request.form['cid'])
    if ipfs_response is None:
        return jsonify({'error': 'File not removed'}), 400
    else:
        return ipfs_response

@app.route('/tokenize_file', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub', 'cid', 'allocation'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
@require_network_features
def tokenize_file():
    cid = request.form['cid']
    try:
        allocation = int(request.form['allocation'])
    except ValueError:
        return jsonify({'error': 'Allocation must be a whole number', 'success': False}), 400
    if allocation <= 0:
        return jsonify({'error': 'Allocation must be greater than zero', 'success': False}), 400

    # A deployment or mint that timed out earlier may have landed since.
    PINTHEON.reconcile_pending_transactions()
    for kind, what in (('file_token_deploy', 'The token contract deployment'), ('file_token_mint', 'The token mint')):
        waiting = PINTHEON.pending_transaction(kind, cid=cid)
        if waiting:
            return jsonify({'error': PINTHEON._pending_notice(waiting, what), 'success': False, 'pending': True}), 400

    file_data = PINTHEON.file_data_from_cid(cid)
    if file_data is None:
        return jsonify({'error': 'File not found', 'success': False}), 400

    contract_id = file_data['ContractID']
    mint_pending = file_data.get('MintPending', False)
    if len(contract_id) > 0 and not mint_pending:
        return jsonify({'error': 'File already tokenized', 'success': False}), 400

    if len(contract_id) == 0:
        contract_result = PINTHEON.deploy_ipfs_token(file_data['Name'], cid, file_data['Name'], PINTHEON.url_host)
        if not contract_result.get('success'):
            return _transaction_response(contract_result, 'Contract deployment failed')
        contract_id = contract_result['address']
        # Recorded before minting so a failed mint can be retried against the
        # same contract instead of deploying a second one.
        PINTHEON.update_file_contract_id(cid, contract_id, mint_pending=True)
    elif PINTHEON.file_mint_landed(cid, contract_id):
        # An earlier mint timed out here but did reach the ledger.
        data = PINTHEON.get_dashboard_data() or {}
        data['success'] = True
        return jsonify(data)

    result = PINTHEON.ipfs_custodial_mint(cid, contract_id, allocation)
    if result.get('success'):
        PINTHEON.set_file_mint_pending(cid, False)
    return _transaction_response(result, 'Minting failed')

@app.route('/send_file_token', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub', 'cid', 'amount', 'to_address'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
@require_network_features
def send_file_token():
    file_data = PINTHEON.file_data_from_cid(request.form['cid'])
    try:
        amount = int(request.form['amount'])
    except ValueError:
        return jsonify({'error': 'Amount must be a whole number', 'success': False}), 400
    if file_data is None or amount <= 0 or len(file_data['ContractID']) == 0:
        return jsonify({'error': 'Nothing to send: check the amount and that the file is tokenized', 'success': False}), 400
    result = PINTHEON.ipfs_token_send(request.form['cid'], file_data['ContractID'], request.form['to_address'], amount)
    return _transaction_response(result, 'Token send failed')

@app.route('/send_token', methods=['POST'])
@require_local_access
@require_fields(['name', 'token_id', 'client_pub', 'token', 'amount', 'to_address'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
def send_token():
    try:
        amount = int(request.form['amount'])
    except ValueError:
        return jsonify({'error': 'Amount must be a whole number', 'success': False}), 400
    if amount <= 0:
        return jsonify({'error': 'Amount must be greater than zero', 'success': False}), 400
    if request.form['token_id'] == PINTHEON.OPUS_ID and not PINTHEON.opus_available:
        return jsonify({'error': 'OPUS is not available in this release.', 'code': 'opus_off', 'success': False}), 409
    result = PINTHEON.token_send(request.form['token_id'], request.form['to_address'], amount)
    return _transaction_response(result, 'Token send failed')

@app.route('/publish_file', methods=['POST'])
@require_local_access
@require_fields(['name', 'cid', 'client_pub', 'token', 'encrypted', 'receiver_pub'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
@require_network_features
def publish_file():
    cid = request.form['cid']
    if request.form['encrypted'] == 'true':
        result = PINTHEON.publish_encrypted_file(request.form['receiver_pub'], cid)
    else:
        result = PINTHEON.publish_file(cid)
    return _transaction_response(result, 'Publish failed')

@app.route('/activate_network', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
def activate_network():
    try:
        warning = PINTHEON.activate_network()
    except NodeSetupError as e:
        # Nothing is lost: the owner can fix the cause and try again.
        return jsonify({'error': str(e), 'success': False}), 400
    data = PINTHEON.get_dashboard_data() or {}
    if warning:
        data['warning'] = warning
    return data, 200

@app.route('/add_to_namespace', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub', 'cid'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
def add_to_namespace():
    if 'name' in request.form:
        ipfs_response = PINTHEON.add_cid_to_ipns(request.form['cid'], request.form['name'])
    else:
        ipfs_response = PINTHEON.add_cid_to_ipns(request.form['cid'])
    if ipfs_response is None:
        return jsonify({'error': 'Could not publish to IPNS'}), 400
    else:
        return ipfs_response

@app.route('/dashboard_data', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
def dashboard_data():
    data = PINTHEON.get_dashboard_data()
    if data is None:
        return jsonify({'error': 'Cannot get dash data'}), 400
    else:
        return data, 200

@app.route('/update_file_ipns_hashes', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
def update_file_ipns_hashes():
    """Update IPNSHash for all existing files based on their directory."""
    updated = PINTHEON.update_file_ipns_hashes()
    data = PINTHEON.get_dashboard_data()
    if data is None:
        return jsonify({'error': 'Cannot get dash data'}), 400
    else:
        data['updated_count'] = updated
        return data, 200

##DATA##
# The owner's databases, for the Data section of the admin page. Every route
# is a session-signed JSON POST, like the rest of the admin interface.

DATA_REQUEST_LIMIT = 8 * MEGABYTE


# Input that is well-formed but absurd, such as a number too big to store or
# brackets nested thousands deep, is refused like any other bad request.
ABSURD_INPUT = (OverflowError, RecursionError)


def _too_large():
    if (request.content_length or 0) > DATA_REQUEST_LIMIT:
        return True
    # A body of unknown length could be any size.
    return request.content_length is None and 'Transfer-Encoding' in request.headers


def data_route(action):
    def decorator(f):
        @require_local_access
        @require_fields(['token', 'client_pub'], source='json')
        @require_session_state(state='idle', active=True)
        @require_token_verification('client_pub', 'token', source='json')
        def checked():
            return f(request.get_json())

        def wrapper():
            if _too_large():
                return jsonify({'error': 'That is too much to send at once.'}), 413
            try:
                result = checked()
            except ABSURD_INPUT:
                return jsonify({'error': 'The request is not understood.'}), 400
            except DataError as error:
                return jsonify({'error': str(error)}), error.status
            except sqlite3.Error as error:
                print(f'Database error in /data/{action}: {error}')
                return jsonify({'error': 'The database could not be read or changed.'}), 500
            return result if not isinstance(result, (dict, list)) else jsonify(result)

        checked.__name__ = 'data_' + action
        app.add_url_rule('/data/' + action, endpoint='data_' + action, view_func=wrapper, methods=['POST'])
        return f
    return decorator


@data_route('databases')
def data_databases(req):
    return {'databases': DATA.list_databases()}


@data_route('create')
def data_create(req):
    return DATA.create_database(req.get('name'))


@data_route('describe')
def data_describe(req):
    return DATA.describe(req.get('db'))


@data_route('rename')
def data_rename(req):
    return DATA.rename_database(req.get('db'), req.get('name'))


@data_route('delete')
def data_delete(req):
    DATA.delete_database(req.get('db'))
    REGISTRY.forget_database(req.get('db'))
    return {'databases': DATA.list_databases()}


@data_route('add_sheet')
def data_add_sheet(req):
    sheet = DATA.add_sheet(req.get('db'), req.get('name'))
    return dict(DATA.describe(req.get('db')), sheet=sheet)


@data_route('rename_sheet')
def data_rename_sheet(req):
    DATA.rename_sheet(req.get('db'), req.get('sheet'), req.get('name'))
    return DATA.describe(req.get('db'))


@data_route('delete_sheet')
def data_delete_sheet(req):
    DATA.delete_sheet(req.get('db'), req.get('sheet'))
    return DATA.describe(req.get('db'))


@data_route('add_column')
def data_add_column(req):
    DATA.add_column(req.get('db'), req.get('sheet'), req.get('name'), req.get('type') or 'text', req.get('options'))
    return DATA.describe(req.get('db'))


@data_route('update_column')
def data_update_column(req):
    DATA.update_column(req.get('db'), req.get('sheet'), req.get('column'),
                       name=req.get('name'), kind=req.get('type'), options=req.get('options'))
    return DATA.describe(req.get('db'))


@data_route('delete_column')
def data_delete_column(req):
    DATA.delete_column(req.get('db'), req.get('sheet'), req.get('column'))
    return DATA.describe(req.get('db'))


@data_route('rows')
def data_rows(req):
    return DATA.rows(req.get('db'), req.get('sheet'), limit=req.get('limit', 100), offset=req.get('offset', 0),
                     sort=req.get('sort'), descending=bool(req.get('descending')),
                     filters=req.get('filters'), search=req.get('search'))


@data_route('apply')
def data_apply(req):
    return DATA.apply(req.get('db'), req.get('sheet'), updates=req.get('updates'), adds=req.get('adds'))


@data_route('delete_rows')
def data_delete_rows(req):
    return {'deleted': DATA.delete_rows(req.get('db'), req.get('sheet'), req.get('ids'))}


@data_route('import_csv')
def data_import_csv(req):
    text = req.get('csv')
    if not isinstance(text, str):
        raise DataError('The file is not a CSV file.')
    return DATA.import_csv(req.get('db'), req.get('sheet'), text)


@data_route('export_csv')
def data_export_csv(req):
    name, text = DATA.export_csv(req.get('db'), req.get('sheet'))
    return {'name': name, 'csv': text}


@data_route('download')
def data_download(req):
    handle, path = tempfile.mkstemp(suffix='.sqlite')
    os.close(handle)

    def discard():
        try:
            os.remove(path)
        except OSError:
            pass
    try:
        DATA.export_copy(req.get('db'), path)
        response = send_file(path, mimetype='application/vnd.sqlite3', as_attachment=True, download_name='database.sqlite')
    except BaseException:
        discard()
        raise
    response.call_on_close(discard)
    response.headers['Cache-Control'] = 'no-store'
    return response


##KEYS AND LINKS, FOR THE OWNER##

DATA_SCRIPT = re.compile(rb'<script[^>]+src\s*=\s*["\']?/data/client\.js', re.I)
PAGE_READ_LIMIT = 2 * MEGABYTE


def _page_html(page):
    """The HTML of the homepage or of a file on the node, or None if there is
    nothing to read."""
    if page != HOMEPAGE:
        return PINTHEON.read_file(page, PAGE_READ_LIMIT)
    kind = str(PINTHEON.homepage_type).lower()
    if kind in ('2', 'upload'):
        if not _custom_homepage_exists():
            return None
        with open(os.path.join(CUSTOM_HOMEPAGE_PATH, _get_custom_homepage_file()), 'rb') as handle:
            return handle.read(PAGE_READ_LIMIT)
    if kind in ('1', 'ipfs-hash') and PINTHEON.homepage_hash not in (None, '', 'none'):
        return PINTHEON.read_file(PINTHEON.homepage_hash, PAGE_READ_LIMIT)
    return None


def _page_ready(page):
    """Whether the page already loads the data script: True, False, or None
    when the page could not be read."""
    try:
        html = _page_html(page)
    except (OSError, requests.exceptions.RequestException) as error:
        print(f'Could not read page {page}: {error}')
        html = None
    return None if html is None else bool(DATA_SCRIPT.search(html))


def _links(database_id=None):
    names = {d['id']: d['name'] for d in DATA.list_databases()}
    return [dict(link, database_name=names.get(link['database']), ready=_page_ready(link['page']))
            for link in REGISTRY.links(database_id)]


def _link(page, database_id):
    DATA.describe(database_id)
    if page != HOMEPAGE and not (isinstance(page, str) and PINTHEON.is_html_file(page)):
        raise DataError('Choose the homepage or an HTML file on this node.')
    REGISTRY.link(page, database_id)


@data_route('keys')
def data_keys(req):
    return {'keys': REGISTRY.keys()}


@data_route('create_key')
def data_create_key(req):
    record, secret = REGISTRY.create_key(req.get('name'), req.get('permissions'), req.get('expires_hours'))
    return {'key': record, 'secret': secret, 'keys': REGISTRY.keys()}


@data_route('remove_key')
def data_remove_key(req):
    REGISTRY.remove_key(req.get('id'))
    return {'keys': REGISTRY.keys()}


@data_route('links')
def data_links(req):
    return {'links': _links(req.get('db'))}


@data_route('link')
def data_link(req):
    _link(req.get('page'), req.get('db'))
    return {'links': _links(req.get('db'))}


@data_route('unlink')
def data_unlink(req):
    REGISTRY.unlink(req.get('page'))
    return {'links': _links(req.get('db'))}


##WHAT VISITORS OF A PAGE MAY DO, SET BY THE OWNER##

def _policy_view(page):
    database_id = REGISTRY.linked_database(page)
    if database_id is None:
        raise DataError('That page is not linked.', 404)
    described = DATA.describe(database_id)
    policies = REGISTRY.policies(page)
    nothing = {'see': False, 'add': False, 'see_columns': [], 'add_columns': []}
    return {'page': page, 'database': database_id, 'database_name': described['name'],
            'sheets': [{'id': sheet['id'], 'name': sheet['name'], 'columns': sheet['columns'],
                        'policy': policies.get(sheet['id'], nothing)} for sheet in described['sheets']]}


@data_route('policies')
def data_policies(req):
    return _policy_view(req.get('page'))


@data_route('set_policy')
def data_set_policy(req):
    page = req.get('page')
    view = _policy_view(page)
    sheet = next((s for s in view['sheets'] if str(s['id']) == str(req.get('sheet'))), None)
    if sheet is None:
        raise DataError('No such sheet.', 404)
    REGISTRY.set_policy(page, sheet['id'], see=req.get('see'), add=req.get('add'),
                        see_columns=req.get('see_columns'), add_columns=req.get('add_columns'))
    return _policy_view(page)


SCRIPT_LINE = b'<script src="/data/client.js"></script>'


def _with_script(html):
    """The page with the data script line added, in the head if it has one."""
    if DATA_SCRIPT.search(html):
        return html
    for closing in (rb'</head\s*>', rb'</body\s*>'):
        found = re.search(closing, html, re.I)
        if found:
            return html[:found.start()] + SCRIPT_LINE + b'\n' + html[found.start():]
    return html + b'\n' + SCRIPT_LINE + b'\n'


def _copy_with_script(cid):
    """Add a copy of an HTML file on the node with the script line in it.
    Returns the copy's address. The original is left as it is."""
    html = PINTHEON.read_file(cid, PAGE_READ_LIMIT + 1)
    if html is None:
        raise DataError('The page could not be read from this node.')
    if len(html) > PAGE_READ_LIMIT:
        raise DataError('The page is too large to change here. Add the line to it yourself.')
    record = next((f for f in PINTHEON.get_files() if f.get('CID') == cid), None)
    name = record['Name'] if record else 'page.html'
    added = PINTHEON.add_file_to_ipfs(file_name=name, file_type='text/html', file_data=_with_script(html), return_file_info=True)
    if not isinstance(added, dict) or not added.get('Hash'):
        raise DataError('The copy could not be added to this node.')
    return added['Hash']


@data_route('add_script')
def data_add_script(req):
    """'Add it for me': put the script line into a linked page."""
    page = req.get('page')
    if REGISTRY.linked_database(page) is None:
        raise DataError('That page is not linked.', 404)
    if _page_ready(page):
        return {'changed': False, 'page': page}
    kind = str(PINTHEON.homepage_type).lower()
    if page == HOMEPAGE and kind in ('2', 'upload'):
        if not _custom_homepage_exists():
            raise DataError('There is no uploaded website to change.')
        path = os.path.join(CUSTOM_HOMEPAGE_PATH, _get_custom_homepage_file())
        if os.path.getsize(path) > PAGE_READ_LIMIT:
            raise DataError('The page is too large to change here. Add the line to it yourself.')
        with open(path, 'rb') as handle:
            html = handle.read()
        with open(path + '.new', 'wb') as handle:
            handle.write(_with_script(html))
        os.replace(path + '.new', path)
        return {'changed': True, 'page': page}
    if page == HOMEPAGE:
        if kind not in ('1', 'ipfs-hash') or PINTHEON.homepage_hash in (None, '', 'none'):
            raise DataError('Set a homepage in Settings first.')
        PINTHEON.homepage_hash = _copy_with_script(PINTHEON.homepage_hash)
        PINTHEON.update_customization()
        return {'changed': True, 'page': page, 'new_address': PINTHEON.homepage_hash}
    copy = _copy_with_script(page)
    REGISTRY.move_link(page, copy)
    return {'changed': True, 'page': copy, 'new_address': copy}


##DATA, FOR THE VISITORS OF A LINKED PAGE##
# These are the only data routes meant to be reached from the internet. A
# page holds no secret, so nothing here trusts the page: every request is
# checked against what the owner opened for that page, and counted.

VISITOR_REQUEST_LIMIT = 64 * 1024
VISITOR_PAGE = 100
PASS_SECONDS = 3600
PASS_ADDS = 20
VISITOR_ROWS_PER_DAY = 1000
_PASS_SECRET = secrets.token_bytes(32)
_pass_adds = {}


def _page_of(path):
    """Which linked page a visitor is on, from the path in their address bar."""
    found = re.match(r'^/ipfs/([A-Za-z0-9]{40,120})', str(path or ''))
    if not found:
        return HOMEPAGE
    cid = found.group(1)
    if (REGISTRY.linked_database(cid) is None and cid == PINTHEON.homepage_hash
            and str(PINTHEON.homepage_type).lower() in ('1', 'ipfs-hash')):
        return HOMEPAGE
    return cid


def _sign_pass(payload):
    return hmac.new(_PASS_SECRET, payload.encode('ascii'), hashlib.sha256).hexdigest()


def _new_pass(page, database_id):
    now = int(time.time())
    for old in [key for key, (count, expires) in _pass_adds.items() if expires < now]:
        del _pass_adds[old]
    expires = now + PASS_SECONDS
    payload = base64.urlsafe_b64encode(json.dumps({'i': secrets.token_hex(8), 'p': page, 'd': _pass_database(database_id), 'e': expires}).encode()).decode('ascii')
    return payload + '.' + _sign_pass(payload), expires


def _pass_database(database_id):
    """Stands for a database inside a pass without naming it to the visitor."""
    return hmac.new(_PASS_SECRET, ('database|' + database_id).encode('ascii'), hashlib.sha256).hexdigest()[:16]


def _read_pass(token):
    """What a pass says, if it is one of ours, still in date, and its page is
    still linked to the same database."""
    if not isinstance(token, str) or not token.isascii() or token.count('.') != 1 or len(token) > 600:
        return None
    payload, signature = token.split('.')
    if not hmac.compare_digest(signature, _sign_pass(payload)):
        return None
    # Signed by this node, so it is what _new_pass wrote.
    said = json.loads(base64.urlsafe_b64decode(payload.encode('ascii')))
    database_id = REGISTRY.linked_database(said['p'])
    if said['e'] < time.time() or database_id is None or _pass_database(database_id) != said['d']:
        return None
    return dict(said, d=database_id)


def _same_site():
    """Whether a browser says this request comes from a page of this site.
    Browsers set these headers themselves; a page's code cannot change them.
    A program that is not a browser can send what it likes, and then gets
    only what any visitor is allowed."""
    site = request.headers.get('Sec-Fetch-Site')
    if site:
        return site == 'same-origin'
    origin = request.headers.get('Origin')
    if origin:
        return urlparse(origin).netloc in (request.host, request.headers.get('X-Forwarded-Host'))
    return True


def visitor_route(action, limit):
    def decorator(f):
        def wrapper():
            if request.mimetype != 'application/json':
                return jsonify({'error': 'The request is not understood.'}), 415
            if request.content_length is None or request.content_length > VISITOR_REQUEST_LIMIT:
                return jsonify({'error': 'That is too much to send at once.'}), 413
            if not _same_site():
                return jsonify({'error': 'This can only be used from the page itself.'}), 403
            try:
                body = request.get_json(silent=True)
                if not isinstance(body, dict):
                    return jsonify({'error': 'The request is not understood.'}), 400
                result = f(body)
            except ABSURD_INPUT:
                return jsonify({'error': 'The request is not understood.'}), 400
            except DataError as error:
                return jsonify({'error': str(error)}), error.status
            except sqlite3.Error as error:
                print(f'Database error in /data/pub/{action}: {error}')
                return jsonify({'error': 'That did not work. Try again later.'}), 500
            response = jsonify(result)
            response.headers['Cache-Control'] = 'no-store'
            return response

        wrapper.__name__ = 'visitor_' + action
        app.add_url_rule('/data/pub/' + action, endpoint='visitor_' + action, view_func=limiter.limit(limit)(wrapper), methods=['POST'])
        return f
    return decorator


def _visitor_sheet(body, action):
    """The sheet a visitor asks for and what they may do with it. Anything
    not opened to this page looks the same as something that does not exist."""
    said = _read_pass(body.get('pass'))
    if said is None:
        raise DataError('The pass has run out.', 401)
    closed = DataError('That is not open to visitors of this page.', 403)
    policies = REGISTRY.policies(said['p'])
    for sheet in DATA.describe(said['d'])['sheets']:
        if sheet['name'].lower() == str(body.get('sheet')).lower():
            policy = policies.get(sheet['id'])
            if not policy or not policy[action]:
                raise closed
            allowed = set(policy['see_columns'] if action == 'see' else policy['add_columns'])
            return said, sheet, [c for c in sheet['columns'] if c['id'] in allowed]
    raise closed


def _visitor_column(columns, name):
    for column in columns:
        if column['name'].lower() == str(name).lower():
            return column
    raise DataError(f'There is no column called "{str(name)[:64]}" here.')



# ---------------------------------------------------------------------------
# Private Mail (docs/PRIVATE_MAIL.md). A first version for tests: text only.
# It is there only when the node is started with the mail bridge's socket.
# ---------------------------------------------------------------------------

MAIL_PATH = os.path.join(config.DATA_DIR, 'mail')
MAIL_SOCKET = os.environ.get('PINTHEON_MAIL_SOCKET')
# Where the mail servers are. Metavinci fetches the two addresses for an owner
# with tunnel access and writes them into the running node; they carry the
# servers' passwords, so they are in no image and no container setting.
MAIL_SERVERS_FILE = os.path.join(MAIL_PATH, 'servers.json')
MAIL_SERVER_ADDRESS = re.compile(r'(smp|xftp)://[A-Za-z0-9_=-]{20,90}(:[A-Za-z0-9._~!*-]{1,90})?@[A-Za-z0-9.-]{1,120}(:\d{1,5})?')


def _mail_servers():
    """The two addresses, or MailError('not-set-up'). Read each time the mailbox
    is opened, so that a changed address needs no restart."""
    found = {'smp': os.environ.get('PINTHEON_MAIL_SMP'), 'xftp': os.environ.get('PINTHEON_MAIL_XFTP')}   # for tests
    if not all(found.values()):
        try:
            with open(MAIL_SERVERS_FILE, encoding='utf-8') as f:
                found = json.loads(f.read(8192))
        except (OSError, ValueError):
            raise MailError('not-set-up')
    if not isinstance(found, dict):
        raise MailError('not-set-up')
    for kind in ('smp', 'xftp'):
        address = found.get(kind)
        if not isinstance(address, str) or not MAIL_SERVER_ADDRESS.fullmatch(address) or not address.startswith(kind + ':'):
            raise MailError('not-set-up')
    return found['smp'], found['xftp']
MAIL = Mail(os.path.join(MAIL_PATH, 'index'), MAIL_SOCKET) if MAIL_SOCKET else None

MAIL_WORDS = {
    'closed': 'Private Mail is locked. Open it first.',
    'busy': 'Private Mail is busy fetching mail. Try again in a moment.',
    'opening': 'Private Mail is opening. On a slow disk this can take a minute.',
    'not-set-up': 'Private Mail is not set up yet. Metavinci sets it up for accounts with Node Access or a Collective membership.',
    'bad-name': 'Give the contact a name of up to 60 characters, on one line.',
    'bad-text': 'Write something, up to 12,000 characters. Longer mail comes in a later version.',
    'bad-code': 'That is not a safety number.',
    'not-an-invitation': 'That is not a one-time invitation. Addresses that can be used more than once, and group links, are not accepted.',
    'bridge:not-an-invitation': 'That is not a one-time invitation. Addresses that can be used more than once, and group links, are not accepted.',
    'bridge:invitation-used': 'This invitation was already used. If that was not you, tell the person who sent it.',
    'bridge:own-invitation': 'This is an invitation you made yourself. Give it to the other person.',
    'no-such-contact': 'That contact is not there, or has removed the connection.',
    'not-connected-yet': 'Nobody has used this invitation yet.',
    'not-compared': 'The safety number was not compared yet. Compare it, or choose "Send anyway".',
    'old-mailbox': 'The mail program holds the mailbox of an earlier node, which this node cannot open.',
    'has-a-record': 'This node has mail of its own. Nothing was deleted.',
    'bridge:wrong-key': 'The mailbox could not be opened with this node\'s mail key.',
    'bridge:settings-differ': 'The mail program did not accept its safety settings, so it was not started.',
}


def _mail_key():
    """The mail key, sealed like the node's other secrets: only a login opens it."""
    path = os.path.join(MAIL_PATH, 'key')
    try:
        with open(path) as f:
            return PINTHEON._unseal(f.read())
    except FileNotFoundError:
        pass
    key = secrets.token_urlsafe(32)
    os.makedirs(MAIL_PATH, mode=0o700, exist_ok=True)
    try:
        os.unlink(path + '.new')            # left by a start that was cut off
    except FileNotFoundError:
        pass
    # Made new, by us: never written through something another program put there.
    handle = os.open(path + '.new', os.O_WRONLY | os.O_CREAT | os.O_EXCL | getattr(os, 'O_NOFOLLOW', 0), 0o600)
    with os.fdopen(handle, 'w') as f:
        f.write(PINTHEON._seal(key))
        f.flush()
        os.fsync(f.fileno())
    os.replace(path + '.new', path)
    return key


_mail_opening = threading.Lock()


def _mail_open(wait=True):
    # One at a time: the login and the page may both ask, and only one key may ever be made.
    # A request does not wait for the other: the node answers one request at a time.
    if not _mail_opening.acquire(blocking=wait):
        raise MailError('opening')
    try:
        if not MAIL.is_open:
            smp, xftp = _mail_servers()       # before a key is made: nothing is created on a node without mail
            MAIL.open(_mail_key(), smp, xftp)
    finally:
        _mail_opening.release()


def _mail_open_after_login():
    """Logging in opens the mailbox, so that mail is fetched. A mailbox that
    does not open never stands in the way of the login."""
    if MAIL is None:
        return

    def quietly():
        try:
            _mail_open()
        except MailError as error:
            if error.reason != 'not-set-up':
                print(f'Private Mail did not open: {error.reason}')
        except Exception as error:
            print(f'Private Mail did not open: {type(error).__name__}')
    threading.Thread(target=quietly, daemon=True).start()


def mail_route(action):
    def decorator(f):
        @require_local_access
        @require_fields(['token', 'client_pub'], source='json')
        @require_session_state(state='idle', active=True)
        @require_token_verification('client_pub', 'token', source='json')
        def checked():
            return f(request.get_json())

        def wrapper():
            if MAIL is None:
                abort(404)
            if _too_large():
                return jsonify({'error': 'That is too much to send at once.'}), 413
            try:
                return jsonify(checked())
            except ABSURD_INPUT:
                return jsonify({'error': 'The request is not understood.'}), 400
            except MailError as error:
                return jsonify({'error': MAIL_WORDS.get(error.reason, 'Private Mail could not do that.'), 'reason': error.reason}), 400
            except LinkError:
                return jsonify({'error': 'The mail program is not running, or stopped answering. Private Mail is locked until you open it again.', 'reason': 'no-bridge'}), 503
            except WrongKey:
                return jsonify({'error': 'The record of your mail could not be opened with this node\'s mail key.', 'reason': 'wrong-key'}), 500

        checked.__name__ = 'mail_' + action
        # Under /admin so that the image's proxy rules already let it through.
        app.add_url_rule('/admin/mail/' + action, endpoint='mail_' + action, view_func=limiter.limit('60 per minute')(wrapper), methods=['POST'])
        return f
    return decorator


def _mail_state():
    if not MAIL.is_open:
        return {'open': False, 'opening': _mail_opening.locked(), 'contacts': []}
    shown = ('row', 'name', 'ready', 'compared', 'calls_themselves', 'gone', 'unchanging')
    return {'open': True, 'contacts': [dict({k: c[k] for k in shown}, unexpected=bool(c.get('unexpected')))
                                       for c in MAIL.contacts()]}


@mail_route('state')
def mail_state(data):
    return _mail_state()


@mail_route('open')
def mail_open(data):
    _mail_open(wait=False)
    return _mail_state()


@mail_route('lock')
def mail_lock(data):
    MAIL.lock()
    return _mail_state()


@mail_route('erase_old')
def mail_erase_old(data):
    MAIL.erase_old_mailbox()
    _mail_open(wait=False)
    return _mail_state()


@mail_route('invite')
def mail_invite(data):
    return MAIL.invite(data.get('name'))


@mail_route('accept')
def mail_accept(data):
    return MAIL.accept(data.get('name'), data.get('link'))


@mail_route('messages')
def mail_messages(data):
    messages, missing = MAIL.messages(data.get('contact'))
    shown = []
    for m in messages:
        if m['out']:
            shown.append({'row': m['row'], 'out': True, 'text': m['text'], 'state': m['state'], 'reason': m.get('reason'),
                          # Not written here: the mail program says this mailbox sent it.
                          'taken_over': bool(m.get('taken_over')),
                          'time': m.get('written') or m.get('time')})
        elif not m.get('repeat_of'):
            shown.append({'row': m['row'], 'out': False, 'time': m.get('time'), 'withdrawn': m['withdrawn'],
                          # The first version is the message. Later ones are shown beside it, dated.
                          'text': m['versions'][0]['text'],
                          'changed': [{'text': v['text'], 'seen': v['seen']} for v in m['versions'][1:]],
                          'more_changes': bool(m.get('more_versions'))})
    return {'messages': shown, 'missing': missing}


@mail_route('safety')
def mail_safety(data):
    return {'code': MAIL.safety(data.get('contact'))}


@mail_route('compared')
def mail_compared(data):
    return {'compared': MAIL.compared(data.get('contact'), data.get('code'))}


@mail_route('send')
def mail_send(data):
    return {'row': MAIL.send(data.get('contact'), data.get('text'), anyway=data.get('anyway') is True)}


@app.route('/data/client.js', methods=['GET'])
def data_client_script():
    response = send_from_directory(STATIC_PATH, 'data-client.js', mimetype='text/javascript')
    response.headers['Cache-Control'] = 'no-cache'
    response.headers['X-Content-Type-Options'] = 'nosniff'
    return response


@visitor_route('pass', '60 per hour')
def visitor_pass(body):
    page = _page_of(body.get('page'))
    database_id = REGISTRY.linked_database(page)
    if database_id is None:
        raise DataError('This page is not linked to a database.', 404)
    policies = REGISTRY.policies(page)
    sheets = []
    for sheet in DATA.describe(database_id)['sheets']:
        policy = policies.get(sheet['id'])
        if not policy:
            continue
        sheets.append({
            'name': sheet['name'],
            'see': [c['name'] for c in sheet['columns'] if c['id'] in policy['see_columns']] if policy['see'] else None,
            'add': [{'name': c['name'], 'type': c['type'], 'options': c['options']} for c in sheet['columns'] if c['id'] in policy['add_columns']] if policy['add'] else None,
        })
    token, expires = _new_pass(page, database_id)
    return {'pass': token, 'expires': expires, 'sheets': sheets}


@visitor_route('rows', '600 per hour')
def visitor_rows(body):
    said, sheet, columns = _visitor_sheet(body, 'see')
    filters = body.get('filters') or []
    if not isinstance(filters, list) or not all(isinstance(item, dict) for item in filters):
        raise DataError('A filter is not understood.')
    filters = [dict(item, column=_visitor_column(columns, item.get('column'))['id']) for item in filters]
    sort = body.get('sort')
    try:
        limit = max(1, min(int(body.get('limit', VISITOR_PAGE)), VISITOR_PAGE))
    except (TypeError, ValueError):
        raise DataError('The page asked for is not understood.')
    page = DATA.rows(said['d'], sheet['id'], limit=limit, offset=body.get('offset', 0),
                     sort=_visitor_column(columns, sort)['id'] if sort else None, descending=body.get('descending') is True,
                     filters=filters, search=body.get('search') if isinstance(body.get('search'), str) else None,
                     only=[c['id'] for c in columns])
    names = {str(c['id']): c['name'] for c in columns}
    return {'rows': [{'id': row['id'], 'added': row['created_at'], 'values': {names[k]: v for k, v in row['values'].items()}} for row in page['rows']],
            'total': page['total'], 'offset': page['offset'], 'limit': page['limit']}


@visitor_route('add', '60 per hour')
def visitor_add(body):
    said, sheet, columns = _visitor_sheet(body, 'add')
    values = body.get('values')
    if not isinstance(values, dict) or not values:
        raise DataError('There is nothing to add.')
    row = {str(_visitor_column(columns, name)['id']): value for name, value in values.items()}
    if all(value is None or str(value).strip() == '' for value in row.values()):
        raise DataError('There is nothing to add.')
    used = _pass_adds.get(said['i'], (0, said['e']))[0]
    if used >= PASS_ADDS:
        raise DataError('That is enough for now. Try again later.', 429)
    author = 'visitor:' + said['p']
    today = datetime.now(timezone.utc).strftime('%Y-%m-%dT00:00:00Z')
    if DATA.added_since(said['d'], sheet['id'], author, today) >= VISITOR_ROWS_PER_DAY:
        raise DataError('This page is not taking more today. Try again tomorrow.', 429)
    DATA.add_rows(said['d'], sheet['id'], [row], by=author)
    _pass_adds[said['i']] = (used + 1, said['e'])
    # Nothing about the new row is sent back: adding does not let you read.
    return {'added': True}


##DATA, FOR APPS AND AGENTS WITH A KEY##
# Local admin port only. A key says which databases it may touch and how far.
# Sheets are addressed by number or name and columns by name, so a program
# can work from what a person sees.

def key_route(rule, methods):
    def decorator(f):
        @require_local_access
        def wrapper(**where):
            if _too_large():
                return jsonify({'error': 'That is too much to send at once.'}), 413
            key = _presented_key(allow_form=False)
            if key is None:
                return jsonify({'error': 'A valid key is needed.'}), 401
            body = {}
            try:
                if request.method != 'GET' and request.get_data(cache=True):
                    body = request.get_json(silent=True)
                    if not isinstance(body, dict):
                        return jsonify({'error': 'The request is not understood.'}), 400
                return jsonify(f(key, body, **where))
            except ABSURD_INPUT:
                return jsonify({'error': 'The request is not understood.'}), 400
            except DataError as error:
                return jsonify({'error': str(error)}), error.status
            except sqlite3.Error as error:
                print(f'Database error in {request.path}: {error}')
                return jsonify({'error': 'The database could not be read or changed.'}), 500

        app.add_url_rule('/data/v1' + rule, endpoint='key_' + f.__name__, view_func=wrapper, methods=methods)
        return f
    return decorator


def _need(key, database_id, level):
    if allows_database(key, database_id, level):
        return
    # A key that cannot even read a database is not told whether it exists.
    if not allows_database(key, database_id, 'read'):
        raise DataError('No such database.', 404)
    raise DataError('This key is not allowed to do that.', 403)


def _sheet_for_key(database_id, ref):
    for sheet in DATA.describe(database_id)['sheets']:
        if str(sheet['id']) == str(ref) or sheet['name'].lower() == str(ref).lower():
            return sheet
    raise DataError('No such sheet.', 404)


def _column_for_key(sheet, name):
    for column in sheet['columns']:
        if column['name'].lower() == str(name).lower():
            return column
    raise DataError(f'There is no column called "{str(name)[:64]}" in "{sheet["name"]}".')


def _to_ids(sheet, values):
    if not isinstance(values, dict):
        raise DataError('A row is not understood.')
    return {str(_column_for_key(sheet, name)['id']): value for name, value in values.items()}


def _to_names(sheet, row):
    names = {str(column['id']): column['name'] for column in sheet['columns']}
    return dict(row, values={names[key]: value for key, value in row['values'].items() if key in names})


def _by(key):
    return 'key:' + key['name']


@key_route('/key', ['GET'])
def v1_key(key, body):
    return {'name': key['name'], 'permissions': key['permissions'], 'expires': key['expires']}


@key_route('/files', ['GET'])
def v1_files(key, body):
    if not allows_files(key, 'read'):
        raise DataError('This key is not allowed to do that.', 403)
    return {'files': [{'name': f.get('Name'), 'type': f.get('Type'), 'size': f.get('Size'), 'cid': f.get('CID'),
                       'directory': f.get('Directory') or '/', 'encrypted': str(f.get('Encrypted')).lower() == 'true'}
                      for f in PINTHEON.get_files()]}


@key_route('/databases', ['GET'])
def v1_databases(key, body):
    return {'databases': [d for d in DATA.list_databases() if allows_database(key, d['id'], 'read')]}


@key_route('/databases', ['POST'])
def v1_create_database(key, body):
    if not key['permissions']['create_databases']:
        raise DataError('This key is not allowed to create databases.', 403)
    created = DATA.create_database(body.get('name'))
    REGISTRY.grant(key['id'], created['id'], 'structure')
    return created


@key_route('/databases/<db>', ['GET'])
def v1_database(key, body, db):
    _need(key, db, 'read')
    return DATA.describe(db)


@key_route('/databases/<db>/sheets', ['POST'])
def v1_add_sheet(key, body, db):
    _need(key, db, 'structure')
    columns = body.get('columns') or []
    if not isinstance(columns, list) or not all(isinstance(c, dict) for c in columns):
        raise DataError('The columns are not understood.')
    sheet = DATA.add_sheet(db, body.get('name'))
    for column in columns:
        DATA.add_column(db, sheet, column.get('name'), column.get('type') or 'text', column.get('options'))
    return _sheet_for_key(db, sheet)


@key_route('/databases/<db>/sheets/<sheet>', ['PATCH'])
def v1_rename_sheet(key, body, db, sheet):
    _need(key, db, 'structure')
    found = _sheet_for_key(db, sheet)
    DATA.rename_sheet(db, found['id'], body.get('name'))
    return _sheet_for_key(db, found['id'])


@key_route('/databases/<db>/sheets/<sheet>', ['DELETE'])
def v1_delete_sheet(key, body, db, sheet):
    _need(key, db, 'structure')
    DATA.delete_sheet(db, _sheet_for_key(db, sheet)['id'])
    return DATA.describe(db)


@key_route('/databases/<db>/sheets/<sheet>/columns', ['POST'])
def v1_add_column(key, body, db, sheet):
    _need(key, db, 'structure')
    found = _sheet_for_key(db, sheet)
    DATA.add_column(db, found['id'], body.get('name'), body.get('type') or 'text', body.get('options'))
    return _sheet_for_key(db, found['id'])


@key_route('/databases/<db>/sheets/<sheet>/columns/<column>', ['PATCH'])
def v1_update_column(key, body, db, sheet, column):
    _need(key, db, 'structure')
    found = _sheet_for_key(db, sheet)
    DATA.update_column(db, found['id'], _column_for_key(found, column)['id'],
                       name=body.get('name'), kind=body.get('type'), options=body.get('options'))
    return _sheet_for_key(db, found['id'])


@key_route('/databases/<db>/sheets/<sheet>/columns/<column>', ['DELETE'])
def v1_delete_column(key, body, db, sheet, column):
    _need(key, db, 'structure')
    found = _sheet_for_key(db, sheet)
    DATA.delete_column(db, found['id'], _column_for_key(found, column)['id'])
    return _sheet_for_key(db, found['id'])


@key_route('/databases/<db>/sheets/<sheet>/rows', ['GET'])
def v1_rows(key, body, db, sheet):
    _need(key, db, 'read')
    found = _sheet_for_key(db, sheet)
    filters = []
    if request.args.get('filters'):
        try:
            filters = json.loads(request.args['filters'])
        except ValueError:
            filters = None
        if not isinstance(filters, list) or not all(isinstance(item, dict) for item in filters):
            raise DataError('A filter is not understood.')
        filters = [dict(item, column=_column_for_key(found, item.get('column'))['id']) for item in filters]
    sort = request.args.get('sort')
    page = DATA.rows(db, found['id'], limit=request.args.get('limit', 100), offset=request.args.get('offset', 0),
                     sort=_column_for_key(found, sort)['id'] if sort else None,
                     descending=request.args.get('descending', '') in ('1', 'true'),
                     filters=filters, search=request.args.get('search'))
    return {'rows': [_to_names(found, row) for row in page['rows']], 'total': page['total'], 'offset': page['offset'], 'limit': page['limit']}


@key_route('/databases/<db>/sheets/<sheet>/rows', ['POST'])
def v1_add_rows(key, body, db, sheet):
    _need(key, db, 'write')
    found = _sheet_for_key(db, sheet)
    rows = body.get('rows')
    if not isinstance(rows, list):
        raise DataError('There are no rows to add.')
    added = DATA.add_rows(db, found['id'], [_to_ids(found, values) for values in rows], by=_by(key))
    return {'rows': [_to_names(found, row) for row in added]}


@key_route('/databases/<db>/sheets/<sheet>/rows/<row>', ['PATCH'])
def v1_update_row(key, body, db, sheet, row):
    _need(key, db, 'write')
    found = _sheet_for_key(db, sheet)
    return _to_names(found, DATA.update_row(db, found['id'], row, _to_ids(found, body.get('values'))))


@key_route('/databases/<db>/sheets/<sheet>/rows/<row>', ['DELETE'])
def v1_delete_row(key, body, db, sheet, row):
    _need(key, db, 'write')
    found = _sheet_for_key(db, sheet)
    if DATA.delete_rows(db, found['id'], [row]) == 0:
        raise DataError('That row no longer exists.', 404)
    return {'deleted': 1}


@key_route('/links', ['GET'])
def v1_links(key, body):
    return {'links': [link for link in _links() if allows_database(key, link['database'], 'read')]}


@key_route('/links', ['PUT'])
def v1_link(key, body):
    database_id = body.get('database')
    _need(key, database_id if isinstance(database_id, str) else '', 'structure')
    # Moving a page away from another database needs the same say over that one.
    for link in REGISTRY.links():
        if link['page'] == body.get('page') and not allows_database(key, link['database'], 'structure'):
            raise DataError('That page is linked to a database this key may not change.', 403)
    _link(body.get('page'), database_id)
    return {'links': [link for link in _links() if allows_database(key, link['database'], 'read')]}


@key_route('/links', ['DELETE'])
def v1_unlink(key, body):
    page = body.get('page') or request.args.get('page')
    for link in REGISTRY.links():
        if link['page'] == page:
            _need(key, link['database'], 'structure')
            REGISTRY.unlink(page)
            return {'links': [item for item in _links() if allows_database(key, item['database'], 'read')]}
    raise DataError('That page is not linked.', 404)


@app.route('/update_theme', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub', 'theme'], source='json')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='json')
def update_theme():
    req = request.get_json()
    theme = req['theme']
    if isinstance(theme, bool) or not isinstance(theme, int) or not 0 <= theme < len(PINTHEON.themes):
        return jsonify({'error': 'Unknown theme'}), 400
    PINTHEON.theme = theme
    PINTHEON.update_customization()
    data = PINTHEON.get_dashboard_data()
    if data is None:
        return jsonify({'error': 'Cannot get dash data'}), 400
    else:
        return data, 200
    

@app.route('/update_homepage_type', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub', 'homepage_type'], source='json')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='json')
def update_homepage_type():
    req = request.get_json()
    PINTHEON.homepage_type = req['homepage_type']
    PINTHEON.update_customization()
    data = PINTHEON.get_dashboard_data()
    if data is None:
        return jsonify({'success': False, 'error': 'Cannot get dash data'}), 400
    else:
        data['success'] = True
        return data, 200
    
@app.route('/update_homepage_hash', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub', 'hash'], source='json')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='json')
def update_homepage_hash():
    req = request.get_json()
    PINTHEON.homepage_hash = req['hash']
    PINTHEON.update_customization()
    data = PINTHEON.get_dashboard_data()
    if data is None:
        return jsonify({'success': False, 'error': 'Cannot get dash data'}), 400
    else:
        data['success'] = True
        return data, 200
    
@app.route('/hash_is_html', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub', 'hash'], source='json')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='json')
def hash_is_html():
    req = request.get_json()
    result = PINTHEON.is_html_file(req['hash'])

    if result is False:
        return jsonify({'success': False, 'message': 'File not found, ot not valid.'}), 400
    else:
        return jsonify({'success': True, 'message': 'File is html.'})

@app.route('/update_bg_img', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
def update_bg_img():
    file = request.files['file']
    cid = None
    PINTHEON.all_file_info()
    print(file.mimetype)
    if PINTHEON.file_name_exists(file.filename, file.mimetype):
        print('HERE!!!')
        files = PINTHEON.update_file_as_bg_img(file.filename)
        cid = _get_file_cid(file, files)
    else:
        files = _handle_upload(required=['token', 'client_pub'], request=request, is_bg_img=True)
        # Check if _handle_upload returned an error tuple
        if isinstance(files, tuple):
            return files
        cid = _get_file_cid(file, files)
    if cid is not None:
        PINTHEON.bg_img = _ensure_protocol(PINTHEON.url_host)+'/ipfs/'+cid
        PINTHEON.update_node_data()
    PINTHEON.update_customization()
    data = PINTHEON.get_dashboard_data()
    if data is None:
        return jsonify({'error': 'Cannot get dash data'}), 400
    else:
        return data, 200

@app.route('/remove_bg_img', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
def remove_bg_img():
    PINTHEON.remove_file_as_bg_img()
    PINTHEON.bg_img = None
    PINTHEON.update_customization()
    data = PINTHEON.get_dashboard_data()
    if data is None:
        return jsonify({'error': 'Cannot get dash data'}), 400
    else:
        return data, 200

@app.route('/upload_homepage', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
def upload_homepage():
    """Upload a ZIP file containing the custom homepage"""
    print(f"DEBUG: upload_homepage called")
    print(f"DEBUG: request.files keys: {list(request.files.keys())}")
    print(f"DEBUG: request.form keys: {list(request.form.keys())}")
    print(f"DEBUG: PINTHEON.state: {PINTHEON.state}")
    print(f"DEBUG: PINTHEON.session_active: {PINTHEON.session_active}")
    
    if 'file' not in request.files:
        print(f"DEBUG: No file in request.files")
        return jsonify({'error': 'No file uploaded'}), 400
    
    file = request.files['file']
    print(f"DEBUG: file.filename: {file.filename}")
    print(f"DEBUG: file.mimetype: {file.mimetype}")
    
    if file.filename == '':
        print(f"DEBUG: Empty filename")
        return jsonify({'error': 'No file selected'}), 400
    
    # Check if it's a ZIP file
    if not file.filename.lower().endswith('.zip'):
        print(f"DEBUG: Not a ZIP file: {file.filename}")
        return jsonify({'error': 'Please upload a ZIP file containing your website'}), 400
    
    # Save the ZIP file temporarily and extract it
    try:
        # Save ZIP file to a temporary location
        with tempfile.NamedTemporaryFile(delete=False, suffix='.zip') as tmp_file:
            file.save(tmp_file.name)
            zip_path = tmp_file.name
        
        print(f"DEBUG: Saved ZIP to {zip_path}")
        
        # Extract ZIP file
        if _extract_zip_to_homepage(zip_path):
            print(f"DEBUG: ZIP extraction successful")
            # Clean up the temporary ZIP file
            os.remove(zip_path)
            
            # Check if an index file was created
            if _custom_homepage_exists():
                print(f"DEBUG: Custom homepage exists")
                return jsonify({'success': True, 'message': 'Homepage uploaded successfully'}), 200
            else:
                print(f"DEBUG: No index file found")
                return jsonify({'error': 'No index.html, index.htm, or index.php found in the ZIP file'}), 400
        else:
            print(f"DEBUG: ZIP extraction failed")
            # Clean up the temporary ZIP file even if extraction failed
            if os.path.exists(zip_path):
                os.remove(zip_path)
            return jsonify({'error': 'Failed to extract ZIP file'}), 400
            
    except Exception as e:
        print(f"DEBUG: Exception in upload_homepage: {str(e)}")
        # Clean up the temporary ZIP file in case of any error
        if 'zip_path' in locals() and os.path.exists(zip_path):
            os.remove(zip_path)
        return jsonify({'error': f'Error processing file: {str(e)}'}), 400

@app.route('/remove_homepage', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
def remove_homepage():
    """Remove the custom homepage"""
    try:
        if os.path.exists(CUSTOM_HOMEPAGE_PATH):
            shutil.rmtree(CUSTOM_HOMEPAGE_PATH)
            os.makedirs(CUSTOM_HOMEPAGE_PATH, exist_ok=True)
        return jsonify({'success': True, 'message': 'Homepage removed successfully'}), 200
    except Exception as e:
        return jsonify({'error': f'Error removing homepage: {str(e)}'}), 400

@app.route('/homepage_status', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
def homepage_status():
    """Get the status of the custom homepage"""
    exists = _custom_homepage_exists()
    if exists:
        index_file = _get_custom_homepage_file()
        return jsonify({
            'exists': True,
            'index_file': index_file,
            'files': os.listdir(CUSTOM_HOMEPAGE_PATH) if os.path.exists(CUSTOM_HOMEPAGE_PATH) else []
        }), 200
    else:
        return jsonify({'exists': False}), 200

@app.route('/api_upload_homepage', methods=['POST'])
@cross_origin()
@require_local_access
def api_upload_homepage():
    """Upload a ZIP file containing the custom homepage, for an app with a key."""
    _key_for_files('write')
    # The homepage is what every visitor runs, so adding files is not enough.
    if not _presented_key()['permissions'].get('homepage'):
        _refuse('This key is not allowed to replace the homepage.', 403)
    
    if 'file' not in request.files:
        return jsonify({'error': 'No file uploaded'}), 400
    
    file = request.files['file']
    if file.filename == '':
        return jsonify({'error': 'No file selected'}), 400
    
    # Check if it's a ZIP file
    if not file.filename.lower().endswith('.zip'):
        return jsonify({'error': 'Please upload a ZIP file containing your website'}), 400
    
    # Save the ZIP file temporarily and extract it
    try:
        # Save ZIP file to a temporary location
        with tempfile.NamedTemporaryFile(delete=False, suffix='.zip') as tmp_file:
            file.save(tmp_file.name)
            zip_path = tmp_file.name
        
        # Extract ZIP file
        if _extract_zip_to_homepage(zip_path):
            # Clean up the temporary ZIP file
            os.remove(zip_path)
            
            # Check if an index file was created
            if _custom_homepage_exists():
                return jsonify({'success': True, 'message': 'Homepage uploaded successfully'}), 200
            else:
                return jsonify({'error': 'No index.html, index.htm, or index.php found in the ZIP file'}), 400
        else:
            # Clean up the temporary ZIP file even if extraction failed
            if os.path.exists(zip_path):
                os.remove(zip_path)
            return jsonify({'error': 'Failed to extract ZIP file'}), 400
            
    except Exception as e:
        # Clean up the temporary ZIP file in case of any error
        if 'zip_path' in locals() and os.path.exists(zip_path):
            os.remove(zip_path)
        return jsonify({'error': f'Error processing file: {str(e)}'}), 400

@app.route('/create_pin', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub', 'cid', 'filename', 'offer_price', 'pin_qty'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
@require_network_features
@require_pinning
def create_pin():
    try:
        offer_price = int(request.form['offer_price'])
        pin_qty = int(request.form['pin_qty'])
    except ValueError:
        return jsonify({'error': 'Offer price and pin quantity must be whole numbers', 'success': False}), 400
    result = PINTHEON.create_pin_request(request.form['cid'], request.form['filename'], offer_price, pin_qty)
    return _transaction_response(result, 'Pin creation failed')

@app.route('/cancel_pin', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub', 'cid'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
@require_network_features
@require_pinning
def cancel_pin():
    result = PINTHEON.cancel_pin_request(request.form['cid'])
    return _transaction_response(result, 'Pin cancellation failed')

@app.route('/refresh_pin_status', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub', 'cid'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
@require_pinning
def refresh_pin_status():
    cid = request.form['cid']
    file_data = PINTHEON.refresh_pin_status(cid)
    if file_data is None:
        return jsonify({'error': 'File not found'}), 400
    return jsonify({'success': True, 'file_data': file_data})

@app.route('/pin_service_info', methods=['GET'])
@require_local_access
@require_pinning
def pin_service_info():
    info = PINTHEON.get_pin_service_info()
    return jsonify(info)

@app.route('/api/pinned_files', methods=['GET'])
@cross_origin()
def api_pinned_files():
    """Return all files with active pin requests.

    Used by CID Hunter to discover which CIDs to verify.
    Requires a key that may read files, as a Bearer header (or the token
    query parameter, which is kept for older clients but ends up in logs).
    """
    refusal = _file_key_refusal('read', allow_query=True)
    if refusal is not None:
        return refusal

    return jsonify(PINTHEON.get_pinned_files_data())


@app.route('/api/heartbeat', methods=['POST'])
@require_local_access
@require_fields(['token', 'client_pub'], source='form')
@require_session_state(state='idle', active=True)
@require_token_verification('client_pub', 'token', source='form')
def api_heartbeat():
    PINTHEON.refresh_balances()
    data = PINTHEON.get_dashboard_data()
    if data != None:
        return data, 200
    else:
        return jsonify({'status': 'ok'}), 200
        

if __name__ == '__main__':
    if config.PREVIEW:
        print(f'Preview of the admin UI: http://{config.HOST}:{config.PORT}/preview')
    # The debugger runs code for whoever can reach it, so it is only ever
    # offered on this machine.
    debugger = config.DEBUG and config.HOST in ('127.0.0.1', 'localhost', '::1')
    if config.DEBUG and not debugger:
        print(f'The debugger is off: {config.HOST} is reachable from other machines.')
    app.run(host=config.HOST, port=config.PORT, debug=debugger)
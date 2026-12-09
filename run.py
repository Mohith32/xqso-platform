"""Start X-QSO.

    python run.py             dashboard + API on http://127.0.0.1:8000
    python run.py --tls       HTTPS only, TLS 1.3, on https://localhost:8443
    python run.py --mtls      as --tls, and every client must present a certificate
                              from the local CA (data/tls/client.crt); for API / MCP use
    python run.py --retrain   retrain the advisor before starting

Starts the hub and the device agents (Alice's phone, Bob's phone, Bob's vault) as
separate processes; the agents hold every user key (zero-knowledge hub).

With --tls / --mtls on a Python linked to OpenSSL 3.5 or later (.venv, Python 3.13),
the only key exchange offered is hybrid post-quantum: X25519MLKEM768 or
SecP256r1MLKEM768. Older OpenSSL falls back to classical key exchange, with a warning.

Builds the dashboard on first run if npm is available.
"""

import os
import shutil
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent
FRONTEND = ROOT / 'frontend'
DATA = Path(os.environ.get('XQSO_DATA', ROOT / 'data'))
sys.path.insert(0, str(ROOT / 'backend'))
mtls = '--mtls' in sys.argv
tls_mode = mtls or '--tls' in sys.argv

PQ_GROUPS = 'X25519MLKEM768:SecP256r1MLKEM768'
PQ_CONF = f"""openssl_conf = openssl_init
[openssl_init]
ssl_conf = ssl_sect
[ssl_sect]
system_default = system_default_sect
[system_default_sect]
MinProtocol = TLSv1.3
Groups = {PQ_GROUPS}
"""

pq = False
if tls_mode:
    # OpenSSL reads its configuration when ssl first loads, so decide before importing it.
    probe = subprocess.run([sys.executable, '-c', 'import ssl; print(int(ssl.OPENSSL_VERSION_INFO >= (3, 5)))'],
                           capture_output=True, text=True)
    pq = probe.stdout.strip() == '1'
    if pq:
        conf = DATA / 'tls' / 'openssl-pq.cnf'
        conf.parent.mkdir(parents=True, exist_ok=True)
        conf.write_text(PQ_CONF)
        os.environ['OPENSSL_CONF'] = str(conf)          # device agents inherit it, so they dial the hub the same way

import ssl  # noqa: E402

if not (FRONTEND / 'dist').exists():
    if not shutil.which('npm'):
        sys.exit('The dashboard is not built and npm was not found. Install Node.js 20+ and run again.')
    subprocess.run('npm install && npm run build', shell=True, cwd=FRONTEND, check=True)

if '--retrain' in sys.argv:
    shutil.rmtree(ROOT / 'backend' / 'models', ignore_errors=True)

import uvicorn  # noqa: E402

if tls_mode:
    from xqso import tls  # noqa: E402
    certs = tls.ensure(DATA)
    os.environ.setdefault('XQSO_HUB_URL', 'https://localhost:8443')     # device agents dial the hub here
    os.environ['XQSO_TLS_DIR'] = str(certs)
    config = uvicorn.Config('xqso.api:app', host='127.0.0.1', port=8443, log_level='warning',
                            ssl_certfile=str(certs / 'server.crt'), ssl_keyfile=str(certs / 'server.key'),
                            ssl_ca_certs=str(certs / 'ca.crt') if mtls else None,
                            ssl_cert_reqs=ssl.CERT_REQUIRED if mtls else ssl.CERT_NONE)
    config.load()
    config.ssl.minimum_version = ssl.TLSVersion.TLSv1_3          # SEC-02: TLS 1.3 only
    kex = f'post-quantum key exchange {PQ_GROUPS.replace(":", " or ")}' if pq else \
        f'CLASSICAL key exchange: {ssl.OPENSSL_VERSION} has no ML-KEM; run with .venv (OpenSSL 3.5+)'
    print(f'X-QSO console: https://localhost:8443  (TLS 1.3{", mutual TLS" if mtls else ""}, {kex}; '
          f'CA certificate: {certs / "ca.crt"})', flush=True)
    uvicorn.Server(config).run()
else:
    port = int(os.environ.get('XQSO_PORT', 8000))
    os.environ.setdefault('XQSO_HUB_URL', f'http://127.0.0.1:{port}')
    print(f'X-QSO console: http://127.0.0.1:{port}', flush=True)
    uvicorn.run('xqso.api:app', host='127.0.0.1', port=port, log_level='warning')

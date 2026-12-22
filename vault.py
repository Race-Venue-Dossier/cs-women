"""Encrypted backup of the page source (data, build scripts, Excel script) as source.enc.

AES-256-GCM, key from PAGE_PASSWORD (password of this page) via PBKDF2-SHA256, 600 000 rounds.
Nothing of the source is ever committed unencrypted. This repository is the folder site/ of the workspace.

  PAGE_PASSWORD=... python site/vault.py lock             # workspace -> site/source.enc
  PAGE_PASSWORD=... python site/vault.py unlock <folder>  # source.enc -> new or empty folder
"""
import base64, io, json, os, re, secrets, sys, tarfile
from cryptography.exceptions import InvalidTag
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.ciphers.aead import AESGCM
from cryptography.hazmat.primitives.kdf.pbkdf2 import PBKDF2HMAC

SITE = os.path.dirname(os.path.abspath(__file__)); WORK = os.path.dirname(SITE)
VAULT = os.path.join(SITE, 'source.enc'); PARTS = ('build', 'data', 'excel')
MAGIC = b'CSW1'; ITER = 600000


def key(pw, salt, n=ITER):
    return PBKDF2HMAC(algorithm=hashes.SHA256(), length=32, salt=salt, iterations=n).derive(pw.encode('utf-8'))


def check_page(pw):
    """A mistyped password would make the backup useless: it must open the published page."""
    html = open(os.path.join(SITE, 'index.html'), encoding='utf-8').read()
    m = re.search(r'\{"s": ?"[^"]+", ?"i": ?"[^"]+", ?"n": ?\d+, ?"c": ?"[^"]+"\}', html)
    if not m: sys.exit('index.html: encrypted block not found')
    e = json.loads(m.group(0)); d = base64.b64decode
    try: AESGCM(key(pw, d(e['s']), e['n'])).decrypt(d(e['i']), d(e['c']), None)
    except InvalidTag: sys.exit('password does not open the published page - nothing written')


def lock(pw):
    check_page(pw)
    buf = io.BytesIO(); n = 0
    with tarfile.open(fileobj=buf, mode='w:gz') as t:
        for part in PARTS:
            for r, ds, fs in os.walk(os.path.join(WORK, part)):
                ds[:] = sorted(d for d in ds if d != '__pycache__')
                for f in sorted(fs):
                    if f == '.DS_Store': continue
                    p = os.path.join(r, f); ti = t.gettarinfo(p, os.path.relpath(p, WORK))
                    ti.uid = ti.gid = 0; ti.uname = ti.gname = ''
                    with open(p, 'rb') as fh: t.addfile(ti, fh)
                    n += 1
    salt = secrets.token_bytes(16); iv = secrets.token_bytes(12)
    blob = MAGIC + salt + iv + AESGCM(key(pw, salt)).encrypt(iv, buf.getvalue(), MAGIC)
    with open(VAULT, 'wb') as fh: fh.write(blob)
    print('locked %d files -> source.enc (%d kB)' % (n, len(blob) // 1024))


def unlock(pw, dst):
    if os.path.isdir(dst) and os.listdir(dst): sys.exit('target folder is not empty: ' + dst)
    with open(VAULT, 'rb') as fh: blob = fh.read()
    if blob[:4] != MAGIC: sys.exit('source.enc: unknown format')
    try: raw = AESGCM(key(pw, blob[4:20])).decrypt(blob[20:32], blob[32:], MAGIC)
    except InvalidTag: sys.exit('source.enc: wrong password')
    os.makedirs(dst, exist_ok=True)
    with tarfile.open(fileobj=io.BytesIO(raw), mode='r:gz') as t:
        for m in t.getmembers():   # checked by hand: the filter option is missing in older Python versions
            if not m.isfile() or m.name.split('/')[0] not in PARTS or '..' in m.name.split('/'): sys.exit('unexpected entry: ' + m.name)
        t.extractall(dst)
    print('unlocked source.enc -> ' + dst)


if __name__ == '__main__':
    pw = os.environ.get('PAGE_PASSWORD', '')
    if not pw: sys.exit('PAGE_PASSWORD is not set')
    if sys.argv[1:] == ['lock']: lock(pw)
    elif len(sys.argv) == 3 and sys.argv[1] == 'unlock': unlock(pw, os.path.abspath(sys.argv[2]))
    else: sys.exit(__doc__)

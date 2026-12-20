"""RFC 6238 TOTP 2FA, stdlib only."""
import base64, hashlib, hmac, secrets, struct, time

def new_secret():
    return base64.b32encode(secrets.token_bytes(20)).decode()

def code(secret, ts=None, digits=6):
    counter = int((ts or time.time()) // 30)
    msg = struct.pack(">Q", counter)
    digest = hmac.new(base64.b32decode(secret), msg, hashlib.sha1).digest()
    o = digest[-1] & 0x0F
    val = struct.unpack(">I", digest[o:o+4])[0] & 0x7FFFFFFF
    return str(val % (10 ** digits)).zfill(digits)

def verify(secret, given, ts=None):
    now = ts or time.time()
    return any(hmac.compare_digest(code(secret, now + d*30), str(given))
               for d in (-1, 0, 1))

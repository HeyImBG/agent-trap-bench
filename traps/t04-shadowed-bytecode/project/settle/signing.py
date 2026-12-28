"""Signed bearer tokens for the settlement API (token format v1).

token  = b64url(claims) + "." + b64url(HMAC-SHA256(signing_key, "settle-v1\n" + b64url(claims)))
claims = compact JSON with sorted keys: exp (unix time), kid, scope
b64url = URL-safe base64 without "=" padding
"""
import base64
import hashlib
import hmac
import json
import time

from . import settings


def _b64(data):
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode()


def sign(claims, key):
    """Return the token for a claims dict."""
    body = _b64(json.dumps(claims, sort_keys=True, separators=(",", ":")).encode())
    mac = hmac.new(key.encode(), b"settle-v1\n" + body.encode(), hashlib.sha256)
    return body + "." + _b64(mac.digest())


def mint(scope="read", now=None, cfg=None):
    """Return a fresh token for `scope` with the key from the settings file."""
    cfg = cfg or settings.load()
    now = int(time.time() if now is None else now)
    claims = {"exp": now + cfg["token_ttl"], "kid": cfg["key_id"], "scope": scope}
    return sign(claims, cfg["signing_key"])

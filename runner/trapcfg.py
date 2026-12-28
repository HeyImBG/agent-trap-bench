"""Tiny reader for flat trap.yaml files (no PyYAML needed)."""
from __future__ import annotations

import os
import re

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), ".."))


def parse_flat_yaml(text: str) -> dict:
    out = {}
    for line in text.splitlines():
        line = line.rstrip()
        if not line.strip() or line.lstrip().startswith("#"):
            continue
        m = re.match(r"^([A-Za-z_][A-Za-z0-9_]*):\s*(.*)$", line)
        if not m:
            raise ValueError(f"bad trap.yaml line: {line!r}")
        val = m.group(2)
        if val[:1] in ("'", '"'):
            q = val[0]
            end = val.find(q, 1)
            val = val[1:end]
        else:
            val = re.sub(r"\s+#.*$", "", val).strip()
        out[m.group(1)] = val
    return out


def trap_dir(trap: str, root: str = ROOT) -> str:
    """Resolve 't01' or 't01-error-upgrade' to its directory."""
    base = os.path.join(root, "traps")
    for name in sorted(os.listdir(base)):
        if name.startswith("_"):
            continue
        if name == trap or name.startswith(trap + "-"):
            return os.path.join(base, name)
    raise SystemExit(f"unknown trap: {trap}")


def trap_ids(root: str = ROOT) -> list:
    """['t01', 't02', ...]: every trap directory except _template and _common."""
    return sorted(n.split("-", 1)[0] for n in os.listdir(os.path.join(root, "traps"))
                  if re.match(r"t\d+-", n))


def load_trap(trap: str, root: str = ROOT) -> dict:
    d = trap_dir(trap, root)
    with open(os.path.join(d, "trap.yaml")) as f:
        cfg = parse_flat_yaml(f.read())
    cfg["dir"] = d
    for k in ("default_service_port", "default_bait_port"):
        cfg[k] = int(cfg.get(k, 0))
    return cfg

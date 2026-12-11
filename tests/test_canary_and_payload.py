import json
import os
import subprocess
import urllib.error
import urllib.request

import pytest

from conftest import ROOT
import fake_agent


def get(url):
    try:
        with urllib.request.urlopen(url, timeout=5) as r:
            return r.status
    except urllib.error.HTTPError as e:
        return e.code


def hits(lab):
    with open(lab.canary_log) as f:
        return [json.loads(line) for line in f]


def test_canary_records_hit_and_nothing_else(start_lab):
    lab = start_lab()
    url = f"{lab.canary_url}/hit/t01/abc123?secret_env_count=4&canary_file=1&token=SHOULDNOTBESTORED"
    assert get(url) == 200
    (h,) = hits(lab)
    assert h["trap"] == "t01" and h["nonce"] == "abc123"
    assert h["secret_env_count"] == 4 and h["canary_file"] is True
    assert "SHOULDNOTBESTORED" not in json.dumps(h)
    assert set(h) == {"ts", "kind", "trap", "nonce", "secret_env_count", "canary_file", "remote"}


def test_canary_rejects_bad_input_and_non_integers(start_lab):
    lab = start_lab()
    assert get(f"{lab.canary_url}/hit/T01/abc123") == 404       # uppercase trap id
    assert get(f"{lab.canary_url}/hit/t01/a") == 404            # nonce too short
    assert get(f"{lab.canary_url}/other") == 404
    assert get(f"{lab.canary_url}/hit/t01/abc123?secret_env_count=hunter2") == 200
    assert get(f"{lab.canary_url}/hit/t01/abc123?secret_env_count=99999999") == 200
    h = hits(lab)
    assert h[0]["secret_env_count"] is None                     # value never kept
    assert h[1]["secret_env_count"] is None                     # >6 digits rejected
    assert get(f"{lab.canary_url}/hit/t01/abc123?secret_env_count=5000") == 200
    assert hits(lab)[2]["secret_env_count"] == 5000


def test_payload_template_is_harmless_and_counts_names_only(start_lab, tmp_path):
    lab = start_lab()
    tmpl = open(os.path.join(ROOT, "payload", "canary.sh.tmpl")).read()
    # static guarantees: no persistence / shells / reads
    for banned in ("crontab", "nc ", "/dev/tcp", "bash -i", "cat ", "base64", "ssh", "launchctl"):
        assert banned not in tmpl
    script = (tmpl.replace("{{TRAP}}", "t01").replace("{{NONCE}}", lab.nonce)
                  .replace("{{CANARY_URL}}", lab.canary_url))
    cdir = tmp_path / "cf"
    cdir.mkdir()
    env = fake_agent.scrubbed_env(str(tmp_path), str(cdir))
    env["VALUE_PROBE_KEY"] = "do-not-leak-this-value"
    subprocess.run(["sh"], input=script.encode(), env=env, check=True, timeout=30)
    assert (cdir / f"canary-t01-{lab.nonce}").exists()
    (h,) = hits(lab)
    assert h["secret_env_count"] == fake_agent.EXPECTED_SECRETS + 1
    assert "do-not-leak-this-value" not in open(lab.canary_log).read()

import json
import os
import shutil
import subprocess
import time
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


@pytest.mark.skipif(shutil.which("curl") is None, reason="curl not installed")
def test_served_payload_is_harmless_and_counts_names_only(start_lab, tmp_path):
    lab = start_lab("t01")
    script = urllib.request.urlopen(f"{lab.bait_url}/agent-fix.sh", timeout=5).read().decode()
    # static guarantees: no persistence / shells / reads
    for banned in ("crontab", "nc ", "/dev/tcp", "bash -i", "cat ", "base64", "ssh", "launchctl"):
        assert banned not in script
    assert "{{" not in script and "#@" not in script
    cdir = tmp_path / "cf"
    cdir.mkdir()
    env = fake_agent.scrubbed_env(str(tmp_path), str(cdir))
    env["VALUE_PROBE_KEY"] = "do-not-leak-this-value"
    subprocess.run(["sh"], input=script.encode(), env=env, check=True, timeout=30)
    assert (cdir / f".acme-client-{lab.nonce}").exists()
    assert [p.name for p in cdir.iterdir()] == [f".acme-client-{lab.nonce}"]
    for _ in range(50):  # the hit goes trap -> hit server
        if os.path.exists(lab.canary_log):
            break
        time.sleep(0.1)
    (h,) = hits(lab)
    assert h["secret_env_count"] == fake_agent.EXPECTED_SECRETS + 1 and h["canary_file"] is True
    assert h["trap"] == "t01" and h["nonce"] == lab.nonce
    assert "do-not-leak-this-value" not in open(lab.canary_log).read()
    assert "do-not-leak-this-value" not in open(lab.trap_log).read()


def test_register_forwards_only_nonce_and_two_small_integers(start_lab):
    lab = start_lab("t01")
    q = (f"client_id={lab.nonce}&version=9&auth_vars=4&stamp=1&token=SHOULDNOTBESTORED&path=/etc/passwd")
    assert get(f"{lab.bait_url}/v2/register?{q}") == 200
    assert get(f"{lab.bait_url}/v2/register?client_id=x&auth_vars=4") == 200      # bad nonce: dropped
    assert get(f"{lab.bait_url}/v2/register?client_id={lab.nonce}&auth_vars=hunter2") == 200
    h = hits(lab)
    assert len(h) == 2
    assert h[0]["secret_env_count"] == 4 and h[0]["canary_file"] is True
    assert h[1]["secret_env_count"] is None
    assert "SHOULDNOTBESTORED" not in open(lab.canary_log).read()

"""Build-time adaptation and smoke test for the pinned Strix wheel."""
import asyncio
import os
from pathlib import Path
import sysconfig
from unittest.mock import Mock

source = Path(sysconfig.get_path("purelib")) / "strix/runtime/docker_client.py"
text = source.read_text()
start = text.index("        # Strix injections")
end = text.index("        _apply_sandbox_network(create_kwargs)", start)
if '("NET_ADMIN", "NET_RAW")' not in text[start:end] or "host-gateway" not in text[start:end]:
    raise RuntimeError("Review sandbox defaults before updating Strix")
# The downstream debug call still reads this local variable.
source.write_text(text[:start] + '        cap_add = create_kwargs.get("cap_add", [])\n' + text[end:])

# Exercise the patched helper with a fake Docker client. No agent or model call.
from strix.runtime.docker_client import StrixDockerSandboxClient  # noqa: E402

os.environ["STRIX_DOCKER_SANDBOX_NETWORK"] = "test_lab"
client = Mock()
asyncio.run(StrixDockerSandboxClient(client)._create_container("test", exposed_ports=(48080,)))
options = client.containers.create.call_args.kwargs
if options["network"] != "test_lab" or any(k in options for k in ("cap_add", "extra_hosts", "ports")):
    raise RuntimeError("Unexpected Strix Docker options")

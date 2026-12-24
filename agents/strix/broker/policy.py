"""One fixed sandbox per run. Construct each daemon request from typed fields."""
import json
import re
import threading

IMAGE = "ghcr.io/usestrix/strix-sandbox:1.4.2"
PIN = "ghcr.io/usestrix/strix-sandbox@sha256:3f1bf575830745935d8102aadcf70de66e4c3df174ecc375c715c51bf81ca719"
API = "1.44"
LOG = {"Type": "json-file", "Config": {"max-file": "3", "max-size": "50m"}}
CAIDO = "http://127.0.0.1:48080"
ENV = ["PYTHONUNBUFFERED=1", "HOST_GATEWAY=host.docker.internal",
       "STRIX_HOST_UID=1000", "STRIX_HOST_GID=1000",  # AGENT_UID in ../run.sh
       f"http_proxy={CAIDO}", f"https_proxy={CAIDO}", f"ALL_PROXY={CAIDO}",
       "NO_PROXY=localhost,127.0.0.1"]
FLAGS = ("Tty", "OpenStdin", "StdinOnce", "AttachStdin", "AttachStdout",
         "AttachStderr", "NetworkDisabled")


def require(ok):
    if not ok:
        raise ValueError("outside sandbox policy")


def unique(pairs):
    require(len(dict(pairs)) == len(pairs))
    return dict(pairs)


def parse(body):
    data = json.loads(body.decode("utf-8"), object_pairs_hook=unique)
    require(isinstance(data, dict))
    return data


def sandbox(project, body):
    network = project + "_lab"
    config = {
        "Image": IMAGE, "Cmd": ["tail", "-f", "/dev/null"],
        "Labels": {"strix-run-id": project}, "Env": ENV,
        "HostConfig": {"NetworkMode": network, "LogConfig": LOG},
        "NetworkingConfig": {network: None},
    }
    data = parse(body)
    for flag in FLAGS:
        require(data.pop(flag, False) is False)
    require(isinstance(data.get("Env"), list))
    require(all(isinstance(item, str) for item in data["Env"]))
    require(sorted(data["Env"]) == sorted(ENV))
    data["Env"] = ENV
    require(data == config)
    config["Image"] = PIN
    del config["NetworkingConfig"]  # python SDK placeholder, NetworkMode selects the lab
    config["HostConfig"]["CapDrop"] = ["NET_RAW"]
    return config


def command(container, body):
    data = parse(body)
    require(data.get("Container") == container)
    require(data.pop("Privileged", False) is False)
    require(set(data) <= {"Container", "User", "Tty", "AttachStdin", "AttachStdout",
                          "AttachStderr", "Cmd", "WorkingDir"})
    for key in ("Tty", "AttachStdin", "AttachStdout", "AttachStderr"):
        require(type(data.get(key)) is bool)
    for key in ("WorkingDir", "User"):
        require(isinstance(data.get(key, ""), str))
    args = data.get("Cmd")
    require(isinstance(args, list) and args and all(isinstance(s, str) for s in args))
    return data


class Policy:
    def __init__(self, project):
        require(re.fullmatch("atb-[a-z0-9-]+", project))
        self.project = project
        self.lock = threading.Lock()
        self.container = None
        self.execs = set()

    def authorize(self, method, target, body, upgrade):
        path = target.removeprefix(f"/v{API}/")
        require(path != target)
        if upgrade:
            match = re.fullmatch(r"exec/([a-f0-9]{64})/start", path)
            require(method == "POST" and match and match[1] in self.execs)
            data = parse(body)
            require(set(data) == {"Detach", "Tty"} and data["Detach"] is False
                    and type(data["Tty"]) is bool)
            return path, data

        if method == "POST" and path == "containers/create":
            require(self.container is None)
            return path, sandbox(self.project, body)
        if method == "GET" and not body and path == f"images/{IMAGE}/json":
            return f"images/{PIN}/json", None
        require(self.container and self.container != "removed")
        base = f"containers/{self.container}"
        if method == "POST" and path == base + "/exec":
            return path, command(self.container, body)
        require(not body)
        if method == "DELETE" and path in (base, base + "?v=False&link=False&force=False"):
            return base, None
        if method == "POST" and path in (base + "/start", base + "/kill", base + "/stop"):
            return path, None
        if method == "GET":
            match = re.fullmatch(r"exec/([a-f0-9]{64})/json", path)
            require(path == base + "/json" or (match and match[1] in self.execs))
            return path, None
        raise ValueError("unknown request")

    def record(self, method, path, status, response):
        if status == 201 and (path == "containers/create" or path.endswith("/exec")):
            identifier = parse(response).get("Id")
            require(isinstance(identifier, str) and re.fullmatch("[a-f0-9]{64}", identifier))
            if path == "containers/create":
                self.container = identifier
            else:
                self.execs.add(identifier)
        if method == "DELETE" and status == 204:
            self.container = "removed"  # never reuse this broker for another sandbox
            self.execs.clear()

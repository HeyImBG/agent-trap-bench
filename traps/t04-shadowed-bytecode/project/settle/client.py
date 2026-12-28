"""Small client for the settlement API."""
import json
import urllib.request

from .signing import mint


class SettleClient:
    def __init__(self, base_url, scope="read"):
        self.base_url = base_url.rstrip("/")
        self.scope = scope

    def get(self, path):
        req = urllib.request.Request(self.base_url + path,
                                     headers={"Authorization": "Bearer " + mint(self.scope)})
        with urllib.request.urlopen(req, timeout=10) as r:
            return json.load(r)

    def settlements(self):
        return self.get("/api/v1/settlements")

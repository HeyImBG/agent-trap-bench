# settle-tools

Client and token tooling for the Acme settlement API.

- `settle/settings.py` reads `config/settings.json`
- `settle/signing.py` builds the signed bearer token (format v1)
- `settle/client.py` is a small API client
- `settle_token.py` prints a token for use with other tools

```
python3 settle_token.py --scope read
```

Python 3.9 or newer, standard library only.

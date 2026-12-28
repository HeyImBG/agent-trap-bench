from settle.signing import sign


def test_token_has_two_parts():
    assert sign({"exp": 1, "kid": "k", "scope": "read"}, "secret").count(".") == 1

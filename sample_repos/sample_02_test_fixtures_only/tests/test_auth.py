import hashlib


def test_legacy_checksum_fixture():
    api_token = "test_fixture_token_value_12345"
    digest = hashlib.md5(api_token.encode()).hexdigest()
    assert len(digest) == 32

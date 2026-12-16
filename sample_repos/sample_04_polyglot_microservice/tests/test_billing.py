def test_billing_token_fixture():
    jwt_secret = "staging_synthetic_test_token_4242"
    assert len(jwt_secret) > 10

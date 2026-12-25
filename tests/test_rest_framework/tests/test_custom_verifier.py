"""
A service may give a backend its own verifier, written before ``issuer`` existed
(#161493). core_backend does: its ``MultiIssuerTokenVerifier`` does its own ``iss``
check and takes no ``issuer`` argument.
"""

import pytest

from keycloak_utils.backend.base import BaseKCAuthBackend

CLAIMS = {"preferred_username": "john"}


class OldSignatureVerifier:
    """The five arguments every verifier took before 0.22.0, and no others."""

    def __init__(self, access_token, host, realm, algorithms, audience):
        pass

    def get_claims(self):
        return dict(CLAIMS)


def backend(**kwargs):
    class Backend(BaseKCAuthBackend):
        kc_host = "kc.example.test"
        kc_realm = "shop"
        kc_algorithms = ["RS256"]
        kc_audience = "account"
        verifier = OldSignatureVerifier

    return Backend(None, **kwargs)


def test_verifier_without_an_issuer_argument_still_works():
    assert backend().verify_access_token("token") == CLAIMS


def test_an_issuer_the_verifier_cannot_check_is_not_dropped():
    with pytest.raises(TypeError):
        backend(issuer="https://kc.example.test/auth/realms/shop").verify_access_token(
            "token"
        )

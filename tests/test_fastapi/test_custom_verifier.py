"""
An async backend with a service's own verifier, written before ``issuer`` existed
(#161493), keeps working.
"""

import asyncio

from keycloak_utils.backend.fastapi import AsyncFastAPIKeycloakAuthBackend

CLAIMS = {"preferred_username": "john"}


class OldSignatureVerifier:
    def __init__(self, access_token, host, realm, algorithms, audience):
        pass

    async def get_claims(self):
        return dict(CLAIMS)


class Backend(AsyncFastAPIKeycloakAuthBackend):
    kc_host = "kc.example.test"
    kc_realm = "shop"
    kc_algorithms = ["RS256"]
    kc_audience = "account"
    verifier = OldSignatureVerifier


def test_async_verifier_without_an_issuer_argument_still_works():
    claims = asyncio.run(Backend(None).verify_access_token("token"))
    assert claims == CLAIMS

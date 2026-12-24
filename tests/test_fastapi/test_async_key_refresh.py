"""
Realm key refresh on the async FastAPI path (#161494): on a bad signature
AsyncFastAPITokenVerifier fetches the key once more and retries. The async manager
keeps its own TTL.
"""

import asyncio
import time
from unittest import mock

import jwt
import pytest
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa

from keycloak_utils.errors import JWTDecodeError, PublicKeyNotFound
from keycloak_utils.manager.fastapi import AsyncFastAPIKeyManager
from keycloak_utils.verifier.fastapi import AsyncFastAPITokenVerifier

HOST = "kc.example.test"
REALM = "shop"
ISSUER = f"https://{HOST}/auth/realms/{REALM}"
AUDIENCE = "account"

get_fresh_key_from_upstream = (
    "keycloak_utils.manager.fastapi.AsyncFastAPIKeyManager.get_fresh_key_from_upstream"
)


def new_key():
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = (
        private_key.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    return private_key, "".join(public_pem.strip().splitlines()[1:-1])


@pytest.fixture(scope="module")
def old_key():
    return new_key()


@pytest.fixture(scope="module")
def rotated_key():
    return new_key()


@pytest.fixture(autouse=True)
def clear_key_cache():
    AsyncFastAPIKeyManager._cache.clear()
    AsyncFastAPIKeyManager._refreshed_at.clear()
    yield
    AsyncFastAPIKeyManager._cache.clear()
    AsyncFastAPIKeyManager._refreshed_at.clear()


def make_token(private_key) -> str:
    now = int(time.time())
    claims = {"iss": ISSUER, "aud": AUDIENCE, "sub": "user-1", "exp": now + 300}
    return jwt.encode(claims, private_key, algorithm="RS256")


def run(token, cached_raw, upstream_raw):
    async def go():
        manager = AsyncFastAPIKeyManager(host=HOST, realm=REALM)
        pem = f"-----BEGIN PUBLIC KEY-----\n{cached_raw}\n-----END PUBLIC KEY-----"
        await manager.set_key(pem)
        verifier = AsyncFastAPITokenVerifier(
            access_token=token,
            host=HOST,
            realm=REALM,
            algorithms=["RS256"],
            audience=AUDIENCE,
        )
        return await verifier.get_claims()

    upstream = mock.AsyncMock(return_value=upstream_raw)
    with mock.patch(get_fresh_key_from_upstream, new=upstream):
        try:
            return asyncio.run(go()), upstream
        except JWTDecodeError as e:
            e.upstream = upstream
            raise


class TestAsyncKeyRotation:
    def test_new_key_token_passes_after_one_refresh(self, old_key, rotated_key):
        claims, upstream = run(make_token(rotated_key[0]), old_key[1], rotated_key[1])
        assert claims["sub"] == "user-1"
        assert upstream.await_count == 1

    def test_old_key_token_refused_after_refresh(self, old_key, rotated_key):
        with pytest.raises(JWTDecodeError) as e:
            run(make_token(old_key[0]), rotated_key[1], rotated_key[1])
        assert e.value.upstream.await_count == 1

    def test_second_bad_signature_does_not_fetch_again(self, old_key, rotated_key):
        forged = make_token(rotated_key[0])
        with pytest.raises(JWTDecodeError) as first:
            run(forged, old_key[1], old_key[1])
        with pytest.raises(JWTDecodeError) as second:
            run(forged, old_key[1], old_key[1])
        assert first.value.upstream.await_count == 1
        assert second.value.upstream.await_count == 0

    def test_unchanged_key_needs_no_fetch(self, old_key):
        claims, upstream = run(make_token(old_key[0]), old_key[1], old_key[1])
        assert claims["sub"] == "user-1"
        assert upstream.await_count == 0

    def test_async_manager_keeps_its_own_ttl(self):
        assert AsyncFastAPIKeyManager(host=HOST, realm=REALM).ttl == 60 * 60 * 24
        assert AsyncFastAPIKeyManager(host=HOST, realm=REALM, ttl=30).ttl == 30


class TestAsyncKeycloakDown:
    """A refresh that fails must leave the cached key: good tokens keep passing."""

    def test_good_token_passes_after_a_forged_one(self, old_key, rotated_key):
        async def go():
            manager = AsyncFastAPIKeyManager(host=HOST, realm=REALM)
            pem = f"-----BEGIN PUBLIC KEY-----\n{old_key[1]}\n-----END PUBLIC KEY-----"
            await manager.set_key(pem)

            def verifier(token):
                return AsyncFastAPITokenVerifier(
                    access_token=token,
                    host=HOST,
                    realm=REALM,
                    algorithms=["RS256"],
                    audience=AUDIENCE,
                )

            with pytest.raises(PublicKeyNotFound):
                await verifier(make_token(rotated_key[0])).get_claims()
            assert await manager.get_key_from_cache() == pem
            return await verifier(make_token(old_key[0])).get_claims()

        upstream = mock.AsyncMock(side_effect=PublicKeyNotFound("down"))
        with mock.patch(get_fresh_key_from_upstream, new=upstream):
            claims = asyncio.run(go())
        assert claims["sub"] == "user-1"
        assert upstream.await_count == 1

"""
Realm key refresh and request timeouts (#161494).

- On a bad signature the verifier fetches the realm key once more and retries; a
  second failure is a normal refusal.
- ``DjangoKeyManager.clear_cache`` deletes the cached key; its TTL is a setting.
- The calls to Keycloak carry a timeout, and a timeout is a library error.
- ``get_claims`` is not cached, so no verifier (and token) is kept alive.

Tokens here are signed with throwaway keys made for the test run. Assertions
never put a token or a key in their message.
"""

import gc
import logging
import time
import weakref
from types import SimpleNamespace
from unittest import mock

import jwt
import pytest
import requests
from cryptography.hazmat.primitives import serialization
from cryptography.hazmat.primitives.asymmetric import rsa
from django.core.cache import cache

from keycloak_utils.backend.rest_framework import (
    DjangoKeycloakSSOAuthBackend,
    DRFKeycloakAuthBackend,
)
from keycloak_utils.contrib.django import conf
from keycloak_utils.errors import (
    AuthInterruptedError,
    JWTDecodeError,
    PublicKeyNotFound,
)
from keycloak_utils.manager.base import BasePublicKeyManager
from keycloak_utils.manager.rest_framework import DjangoKeyManager
from keycloak_utils.verifier.base import BaseTokenVerifier
from keycloak_utils.verifier.rest_framework import DjangoTokenVerifier

HOST = "kc.example.test"
REALM = "shop"
ISSUER = f"https://{HOST}/auth/realms/{REALM}"
AUDIENCE = "account"

get_fresh_key_from_upstream = (
    "keycloak_utils.manager.base.BasePublicKeyManager.get_fresh_key_from_upstream"
)


def new_key():
    """A private key and the raw base64 public key, as Keycloak's realm URL gives it."""
    private_key = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    public_pem = (
        private_key.public_key()
        .public_bytes(
            serialization.Encoding.PEM,
            serialization.PublicFormat.SubjectPublicKeyInfo,
        )
        .decode()
    )
    raw = "".join(public_pem.strip().splitlines()[1:-1])
    return private_key, raw


def pem(raw: str) -> str:
    return f"-----BEGIN PUBLIC KEY-----\n{raw}\n-----END PUBLIC KEY-----"


@pytest.fixture(scope="module")
def old_key():
    return new_key()


@pytest.fixture(scope="module")
def rotated_key():
    return new_key()


@pytest.fixture(scope="module")
def stranger_key():
    return new_key()


@pytest.fixture(autouse=True)
def clear_key_cache(monkeypatch):
    monkeypatch.setattr(conf, "KC_UTILS_KC_ISSUER", None, raising=False)
    cache.clear()
    BasePublicKeyManager._refreshed_at.clear()
    yield
    cache.clear()
    BasePublicKeyManager._refreshed_at.clear()


def make_token(private_key, **overrides) -> str:
    now = int(time.time())
    claims = {
        "iss": ISSUER,
        "aud": AUDIENCE,
        "sub": "user-1",
        "iat": now,
        "exp": now + 300,
    }
    claims.update(overrides)
    return jwt.encode(claims, private_key, algorithm="RS256")


def cache_key_of_realm(raw: str) -> None:
    """Put a key in the Django cache, as an earlier request would have."""
    DjangoKeyManager(host=HOST, realm=REALM).set_key(pem(raw))


def get_claims(token, upstream_raw):
    """Verify through DjangoTokenVerifier; returns (claims, upstream mock)."""
    with mock.patch(get_fresh_key_from_upstream, return_value=upstream_raw) as up:
        verifier = DjangoTokenVerifier(
            access_token=token,
            host=HOST,
            realm=REALM,
            algorithms=["RS256"],
            audience=AUDIENCE,
        )
        try:
            return verifier.get_claims(), up
        except JWTDecodeError as e:
            e.upstream = up
            raise


class TestKeyRotation:
    def test_new_key_token_passes_after_one_refresh(self, old_key, rotated_key):
        """Cached old key, token signed by the new key: one fetch, then it passes."""
        cache_key_of_realm(old_key[1])
        claims, upstream = get_claims(make_token(rotated_key[0]), rotated_key[1])
        assert claims["sub"] == "user-1"
        assert upstream.call_count == 1, "exactly one forced key fetch"
        cached = cache.get(DjangoKeyManager(host=HOST, realm=REALM).cache_key)
        assert cached == pem(rotated_key[1]), "the new key replaces the old one"

    def test_old_key_token_refused_after_refresh(self, old_key, rotated_key):
        cache_key_of_realm(old_key[1])
        get_claims(make_token(rotated_key[0]), rotated_key[1])  # refreshes the key
        with pytest.raises(JWTDecodeError) as e:
            get_claims(make_token(old_key[0]), rotated_key[1])
        assert "Signature verification failed" in str(e.value)
        assert e.value.upstream.call_count == 0, "refused on the new key, no fetch"

    def test_second_signature_failure_is_a_normal_refusal(self, old_key, stranger_key):
        """A token no realm key signed: one refresh, then refused, no loop."""
        cache_key_of_realm(old_key[1])
        with pytest.raises(JWTDecodeError) as e:
            get_claims(make_token(stranger_key[0]), old_key[1])
        assert e.value.upstream.call_count == 1

    def test_other_failures_do_not_fetch_the_key(self, old_key):
        """Only a bad signature refreshes: an expired token is refused at once."""
        cache_key_of_realm(old_key[1])
        token = make_token(old_key[0], exp=int(time.time()) - 60)
        with pytest.raises(JWTDecodeError) as e:
            get_claims(token, old_key[1])
        assert e.value.upstream.call_count == 0

    def test_refresh_is_logged_without_the_token(self, old_key, rotated_key, caplog):
        cache_key_of_realm(old_key[1])
        token = make_token(rotated_key[0])
        with caplog.at_level(logging.INFO, logger="keycloak_utils"):
            get_claims(token, rotated_key[1])
        assert REALM in caplog.text, "the log names the realm whose key is fetched"
        leaked = token in caplog.text or token.split(".")[1] in caplog.text
        assert not leaked, "the log never holds the token"

    def test_backend_turns_the_refusal_into_auth_error(self, old_key, rotated_key):
        cache_key_of_realm(rotated_key[1])
        backend = DRFKeycloakAuthBackend(
            request=None,
            host=HOST,
            realm=REALM,
            algorithms=["RS256"],
            audience=AUDIENCE,
        )
        with mock.patch(get_fresh_key_from_upstream, return_value=rotated_key[1]):
            with pytest.raises(AuthInterruptedError):
                backend.verify_access_token(make_token(old_key[0]))


class TestRefreshLimit:
    """Anyone can send a bad signature, so it may fetch the key once a minute."""

    def test_second_bad_signature_does_not_fetch_again(self, old_key, stranger_key):
        forged = make_token(stranger_key[0])
        cache_key_of_realm(old_key[1])
        with pytest.raises(JWTDecodeError) as first:
            get_claims(forged, old_key[1])
        with pytest.raises(JWTDecodeError) as second:
            get_claims(forged, old_key[1])
        assert first.value.upstream.call_count == 1
        assert second.value.upstream.call_count == 0

    def test_valid_token_still_passes_inside_the_interval(self, old_key, stranger_key):
        cache_key_of_realm(old_key[1])
        with pytest.raises(JWTDecodeError):
            get_claims(make_token(stranger_key[0]), old_key[1])
        claims, upstream = get_claims(make_token(old_key[0]), old_key[1])
        assert claims["sub"] == "user-1"
        assert upstream.call_count == 0

    def test_failed_fetch_uses_the_turn_up(self, old_key, stranger_key):
        forged = make_token(stranger_key[0])
        cache_key_of_realm(old_key[1])
        down = PublicKeyNotFound("down")
        with mock.patch(get_fresh_key_from_upstream, side_effect=down) as up:
            verifier = DjangoTokenVerifier(
                access_token=forged,
                host=HOST,
                realm=REALM,
                algorithms=["RS256"],
                audience=AUDIENCE,
            )
            with pytest.raises(PublicKeyNotFound):
                verifier.get_claims()
        assert up.call_count == 1
        with pytest.raises(JWTDecodeError) as e:
            get_claims(forged, old_key[1])
        assert e.value.upstream.call_count == 0

    def test_limit_is_per_realm(self, old_key, stranger_key):
        cache_key_of_realm(old_key[1])
        with pytest.raises(JWTDecodeError):
            get_claims(make_token(stranger_key[0]), old_key[1])
        assert DjangoKeyManager(host=HOST, realm="other").claim_refresh()
        assert not DjangoKeyManager(host=HOST, realm=REALM).claim_refresh()

    def test_interval_comes_from_the_setting(self, monkeypatch):
        assert conf.KC_UTILS_KC_KEY_REFRESH_INTERVAL == 60
        monkeypatch.setattr(conf, "KC_UTILS_KC_KEY_REFRESH_INTERVAL", 0)
        manager = DjangoKeyManager(host=HOST, realm=REALM)
        assert manager.claim_refresh()
        assert manager.claim_refresh()

    def test_base_manager_limits_in_memory(self, monkeypatch):
        clock = [1000.0]
        monkeypatch.setattr(
            "keycloak_utils.manager.base.time.monotonic",
            lambda: clock[0],
        )
        manager = BasePublicKeyManager(host=HOST, realm=REALM)
        assert manager.claim_refresh()
        assert not BasePublicKeyManager(host=HOST, realm=REALM).claim_refresh()
        assert BasePublicKeyManager(host=HOST, realm="other").claim_refresh()
        clock[0] += 60
        assert manager.claim_refresh()


class TestKeycloakDown:
    """A refresh that fails must leave the cached key: good tokens keep passing."""

    def forged_token_while_down(self, stranger_key):
        down = PublicKeyNotFound("down")
        with mock.patch(get_fresh_key_from_upstream, side_effect=down) as up:
            verifier = DjangoTokenVerifier(
                access_token=make_token(stranger_key[0]),
                host=HOST,
                realm=REALM,
                algorithms=["RS256"],
                audience=AUDIENCE,
            )
            with pytest.raises(PublicKeyNotFound):
                verifier.get_claims()
        return up

    def test_failed_refresh_keeps_the_cached_key(self, old_key, stranger_key):
        cache_key_of_realm(old_key[1])
        upstream = self.forged_token_while_down(stranger_key)
        assert upstream.call_count == 1
        manager = DjangoKeyManager(host=HOST, realm=REALM)
        assert manager.get_key_from_cache() == pem(old_key[1])

    def test_good_token_passes_after_a_forged_one(self, old_key, stranger_key):
        cache_key_of_realm(old_key[1])
        self.forged_token_while_down(stranger_key)
        down = PublicKeyNotFound("down")
        with mock.patch(get_fresh_key_from_upstream, side_effect=down) as up:
            verifier = DjangoTokenVerifier(
                access_token=make_token(old_key[0]),
                host=HOST,
                realm=REALM,
                algorithms=["RS256"],
                audience=AUDIENCE,
            )
            assert verifier.get_claims()["sub"] == "user-1"
        assert up.call_count == 0

    def test_forced_get_key_keeps_the_key_when_the_fetch_fails(self, old_key):
        manager = DjangoKeyManager(host=HOST, realm=REALM)
        manager.set_key(pem(old_key[1]))
        down = PublicKeyNotFound("down")
        with mock.patch(get_fresh_key_from_upstream, side_effect=down):
            with pytest.raises(PublicKeyNotFound):
                manager.get_key(force=True)
        assert manager.get_key_from_cache() == pem(old_key[1])

    def test_base_manager_keeps_the_key_when_the_fetch_fails(self, old_key):
        manager = BasePublicKeyManager(host=HOST, realm=REALM)
        with mock.patch(get_fresh_key_from_upstream, return_value=old_key[1]):
            assert manager.get_key() == pem(old_key[1])
        down = PublicKeyNotFound("down")
        with mock.patch(get_fresh_key_from_upstream, side_effect=down) as up:
            with pytest.raises(PublicKeyNotFound):
                manager.get_key(force=True)
            assert manager.get_key() == pem(old_key[1])
        assert up.call_count == 1
        manager.clear_cache()


class TestBeforeAfter:
    def test_unchanged_key_gives_the_same_claims_without_a_fetch(self, old_key):
        """Key unchanged: same claims as a plain decode, and no extra key fetch."""
        cache_key_of_realm(old_key[1])
        token = make_token(old_key[0])
        before = jwt.decode(
            token,
            key=pem(old_key[1]),
            algorithms=["RS256"],
            audience=AUDIENCE,
        )
        after, upstream = get_claims(token, old_key[1])
        assert after == before
        assert upstream.call_count == 0


class TestDjangoKeyManagerCache:
    def test_clear_cache_deletes_the_key(self, old_key):
        manager = DjangoKeyManager(host=HOST, realm=REALM)
        manager.set_key(pem(old_key[1]))
        assert manager.get_key_from_cache() == pem(old_key[1])
        manager.clear_cache()
        assert manager.get_key_from_cache() is None

    def test_forced_get_key_fetches_again(self, old_key, rotated_key):
        manager = DjangoKeyManager(host=HOST, realm=REALM)
        manager.set_key(pem(old_key[1]))
        with mock.patch(get_fresh_key_from_upstream, return_value=rotated_key[1]):
            assert manager.get_key(force=True) == pem(rotated_key[1])

    def test_default_ttl_is_ten_minutes(self):
        assert DjangoKeyManager(host=HOST, realm=REALM).ttl == 600
        assert conf.KC_UTILS_KC_PUBLIC_KEY_TTL == 600

    def test_ttl_comes_from_the_setting(self, monkeypatch, old_key):
        monkeypatch.setattr(conf, "KC_UTILS_KC_PUBLIC_KEY_TTL", 120)
        manager = DjangoKeyManager(host=HOST, realm=REALM)
        with mock.patch("keycloak_utils.manager.rest_framework.cache") as fake_cache:
            manager.set_key(pem(old_key[1]))
        fake_cache.set.assert_called_once_with(
            manager.cache_key,
            pem(old_key[1]),
            timeout=120,
        )


class TestKeyFetchTimeout:
    def ok_response(self, raw="KEY"):
        return SimpleNamespace(status_code=200, json=lambda: {"public_key": raw})

    def test_base_manager_sets_the_default_timeout(self):
        with mock.patch(
            "keycloak_utils.manager.base.requests.get",
            return_value=self.ok_response(),
        ) as get:
            BasePublicKeyManager(host=HOST, realm=REALM).get_fresh_key_from_upstream()
        assert get.call_args.kwargs["timeout"] == (5, 10)

    def test_django_manager_timeout_comes_from_settings(self, monkeypatch):
        monkeypatch.setattr(conf, "KC_UTILS_KC_CONNECT_TIMEOUT", 2)
        monkeypatch.setattr(conf, "KC_UTILS_KC_READ_TIMEOUT", 3)
        with mock.patch(
            "keycloak_utils.manager.base.requests.get",
            return_value=self.ok_response(),
        ) as get:
            DjangoKeyManager(host=HOST, realm=REALM).get_fresh_key_from_upstream()
        assert get.call_args.kwargs["timeout"] == (2, 3)

    def test_default_timeout_settings(self):
        assert conf.KC_UTILS_KC_CONNECT_TIMEOUT == 5
        assert conf.KC_UTILS_KC_READ_TIMEOUT == 10

    @pytest.mark.parametrize(
        "error",
        [requests.exceptions.ConnectTimeout, requests.exceptions.ReadTimeout],
    )
    def test_timeout_raises_public_key_not_found(self, error):
        with mock.patch(
            "keycloak_utils.manager.base.requests.get",
            side_effect=error("slow"),
        ):
            with pytest.raises(PublicKeyNotFound):
                DjangoKeyManager(host=HOST, realm=REALM).get_key()

    def test_unreachable_keycloak_raises_public_key_not_found(self):
        with mock.patch(
            "keycloak_utils.manager.base.requests.get",
            side_effect=requests.exceptions.ConnectionError("refused"),
        ):
            with pytest.raises(PublicKeyNotFound):
                BasePublicKeyManager(host=HOST, realm=REALM).get_fresh_pem_key()


class SSOBackend(DjangoKeycloakSSOAuthBackend):
    def get_token_request_payload(self) -> dict:
        return {"grant_type": "authorization_code", "code": self.auth_code}


def sso_backend():
    session = mock.MagicMock()
    return SSOBackend(
        request=SimpleNamespace(session=session),
        host=HOST,
        realm=REALM,
        algorithms=["RS256"],
        audience=AUDIENCE,
        auth_code="code",
        auth_code_verifier="verifier",
    )


class TestTokenRequestTimeout:
    post = "keycloak_utils.backend.rest_framework.requests.post"

    def test_token_request_sets_the_timeout(self, monkeypatch):
        monkeypatch.setattr(conf, "KC_UTILS_KC_CONNECT_TIMEOUT", 5)
        monkeypatch.setattr(conf, "KC_UTILS_KC_READ_TIMEOUT", 10)
        response = mock.MagicMock()
        response.json.return_value = {"access_token": "a", "id_token": "i"}
        with mock.patch(self.post, return_value=response) as post:
            assert sso_backend().get_access_token() == "a"
        assert post.call_args.kwargs["timeout"] == (5, 10)

    def test_token_request_timeout_comes_from_settings(self, monkeypatch):
        monkeypatch.setattr(conf, "KC_UTILS_KC_CONNECT_TIMEOUT", 1)
        monkeypatch.setattr(conf, "KC_UTILS_KC_READ_TIMEOUT", 4)
        response = mock.MagicMock()
        response.json.return_value = {"access_token": "a", "id_token": "i"}
        with mock.patch(self.post, return_value=response) as post:
            sso_backend().get_access_token()
        assert post.call_args.kwargs["timeout"] == (1, 4)

    @pytest.mark.parametrize(
        "error",
        [
            requests.exceptions.ConnectTimeout,
            requests.exceptions.ReadTimeout,
            requests.exceptions.ConnectionError,
        ],
    )
    def test_token_request_timeout_raises_auth_error(self, error):
        backend = sso_backend()
        with mock.patch(self.post, side_effect=error("slow")):
            with pytest.raises(backend.AuthError):
                backend.get_access_token()


class TestGetClaimsNotCached:
    def test_get_claims_has_no_lru_cache(self):
        assert not hasattr(BaseTokenVerifier.get_claims, "cache_info")

    def test_verifier_is_released_after_get_claims(self, old_key):
        cache_key_of_realm(old_key[1])
        verifier = DjangoTokenVerifier(
            access_token=make_token(old_key[0]),
            host=HOST,
            realm=REALM,
            algorithms=["RS256"],
            audience=AUDIENCE,
        )
        verifier.get_claims()
        ref = weakref.ref(verifier)
        del verifier
        gc.collect()
        assert ref() is None, "nothing keeps the verifier (and its token) alive"

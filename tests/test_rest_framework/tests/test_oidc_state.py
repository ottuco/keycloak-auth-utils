"""OIDC `state` on the login and logout legs, and the logged `error` (#161496).

`oidc/login` stores a random `state` in the session and sends it to Keycloak;
`oidc/callback` only signs the user in (code leg) or out (logout leg) when the
`state` it gets back matches, and drops the stored value after use. A missing or
different `state` ends on the failure URL with an error.
"""

import logging
from urllib.parse import parse_qs, urlsplit

import pytest
from django.contrib.auth import SESSION_KEY, get_user_model
from django.contrib.auth.models import AnonymousUser
from django.contrib.sessions.backends.cache import SessionStore
from django.test import Client, RequestFactory

from keycloak_utils.contrib.django import conf, views

pytestmark = [
    pytest.mark.django_db,
    pytest.mark.urls("tests.test_rest_framework.oidc_urls"),
]

AUTH_STATE_ERROR = "/error?error=OIDC+authenticate+callback%2C+bad+state+error"
LOGOUT_STATE_ERROR = "/error?error=OIDC+logout+callback%2C+bad+session+state+error"


def _request(path, params=None, *, session=None, user=None):
    request = RequestFactory().get(path, params or {})
    request.session = SessionStore()
    request.session.update(session or {})
    request.session.save()
    request.user = user or AnonymousUser()
    return request


def _query(location):
    return {k: v[0] for k, v in parse_qs(urlsplit(location).query).items()}


@pytest.fixture
def user(monkeypatch):
    user = get_user_model().objects.create_user(username="kc-user")
    calls = []

    def authenticate(*args, **kwargs):
        calls.append(kwargs)
        return user

    monkeypatch.setattr(views.auth, "authenticate", authenticate)
    user.authenticate_calls = calls
    return user


class TestAuthenticateViewSendsState:
    def test_state_is_stored_and_sent(self):
        request = _request("/oidc/login", {"next": "/dashboard", "error": "/error"})

        response = views.AuthenticateView.as_view()(request)

        sent = _query(response["Location"])["state"]
        assert sent == request.session["session_auth_state"]
        assert len(sent) == conf.KC_UTILS_OIDC_RANDOM_SIZE

    def test_state_is_random_per_login(self):
        states = set()
        for _ in range(2):
            request = _request("/oidc/login", {"next": "/dashboard", "error": "/e"})
            views.AuthenticateView.as_view()(request)
            states.add(request.session["session_auth_state"])

        assert len(states) == 2


AUTH_SESSION = {
    "session_next_url": "/dashboard",
    "session_fail_url": "/error",
    "session_challenge": "verifier",
    "session_auth_state": "state-1",
}


class TestAuthCallbackState:
    def test_matching_state_signs_in_and_is_cleared(self, user):
        request = _request(
            "/oidc/callback",
            {"code": "auth-code", "session_state": "kc", "state": "state-1"},
            session=AUTH_SESSION,
        )

        response = views.CallbackView.as_view()(request)

        assert response["Location"] == "/dashboard"
        assert request.session[SESSION_KEY] == str(user.pk)
        assert "session_auth_state" not in request.session

    @pytest.mark.parametrize(
        ("params", "session"),
        [
            pytest.param({}, AUTH_SESSION, id="missing-in-callback"),
            pytest.param({"state": "other"}, AUTH_SESSION, id="different"),
            pytest.param({"state": ""}, AUTH_SESSION, id="empty"),
            pytest.param(
                {"state": "state-1"},
                {k: v for k, v in AUTH_SESSION.items() if k != "session_auth_state"},
                id="missing-in-session",
            ),
        ],
    )
    def test_bad_state_goes_to_failure_and_does_not_sign_in(
        self,
        user,
        params,
        session,
    ):
        request = _request(
            "/oidc/callback",
            {"code": "auth-code", "session_state": "kc", **params},
            session=session,
        )

        response = views.CallbackView.as_view()(request)

        assert response.status_code == 302
        assert response["Location"] == AUTH_STATE_ERROR
        assert SESSION_KEY not in request.session
        assert user.authenticate_calls == []
        assert "session_auth_state" not in request.session

    def test_state_cannot_be_replayed(self, user):
        params = {"code": "auth-code", "session_state": "kc", "state": "state-1"}
        request = _request("/oidc/callback", params, session=AUTH_SESSION)
        views.CallbackView.as_view()(request)

        replay = RequestFactory().get("/oidc/callback", params)
        replay.session = request.session
        replay.user = AnonymousUser()
        replay.session["session_challenge"] = "verifier"
        response = views.CallbackView.as_view()(replay)

        assert response["Location"] == AUTH_STATE_ERROR


LOGOUT_SESSION = {
    "session_next_url": "/dashboard",
    "session_fail_url": "/error",
    "session_logout_state": "state-1",
    "marker": "kept",
}


class TestLogoutCallbackState:
    def test_matching_state_is_cleared_for_an_anonymous_session(self):
        request = _request(
            "/oidc/callback",
            {"state": "state-1"},
            session=LOGOUT_SESSION,
        )

        response = views.CallbackView.as_view()(request)

        assert response["Location"] == "/dashboard"
        assert "session_logout_state" not in request.session

    def test_different_state_goes_to_failure_and_keeps_the_user(self, user):
        request = _request(
            "/oidc/callback",
            {"state": "other"},
            session={**LOGOUT_SESSION, SESSION_KEY: str(user.pk)},
            user=user,
        )

        response = views.CallbackView.as_view()(request)

        assert response["Location"] == LOGOUT_STATE_ERROR
        assert request.session[SESSION_KEY] == str(user.pk)
        assert "session_logout_state" not in request.session

    def test_missing_state_goes_to_failure_and_keeps_the_user(self, user):
        request = _request(
            "/oidc/callback",
            session={**LOGOUT_SESSION, SESSION_KEY: str(user.pk)},
            user=user,
        )

        response = views.CallbackView.as_view()(request)

        assert response["Location"].startswith("/error?error=")
        assert request.session[SESSION_KEY] == str(user.pk)


class TestErrorCallbackState:
    """Only an `error` that answers this session's own login signs the user out."""

    @pytest.mark.parametrize("params", [{}, {"state": "other"}], ids=["missing", "different"])
    def test_error_without_the_login_state_keeps_the_user(self, user, params):
        request = _request(
            "/oidc/callback",
            {"error": "access_denied", **params},
            session={**AUTH_SESSION, SESSION_KEY: str(user.pk)},
            user=user,
        )

        response = views.CallbackView.as_view()(request)

        assert response["Location"] == "/error?error=access_denied"
        assert request.session[SESSION_KEY] == str(user.pk)

    def test_error_with_the_login_state_signs_the_user_out(self, user):
        request = _request(
            "/oidc/callback",
            {"error": "access_denied", "state": "state-1"},
            session={**AUTH_SESSION, SESSION_KEY: str(user.pk)},
            user=user,
        )

        response = views.CallbackView.as_view()(request)

        assert response["Location"] == "/error?error=access_denied"
        assert SESSION_KEY not in request.session


class TestRefusedStateIsLogged:
    @pytest.mark.parametrize(
        ("params", "session"),
        [
            ({"code": "c", "session_state": "kc", "state": "guess-9"}, AUTH_SESSION),
            ({"state": "guess-9"}, {**AUTH_SESSION, "session_logout_state": "state-1"}),
        ],
        ids=["login", "logout"],
    )
    def test_refused_state_leaves_one_warning_without_its_value(
        self, user, caplog, params, session
    ):
        request = _request("/oidc/callback", params, session=session)

        with caplog.at_level(logging.WARNING, logger=views.__name__):
            views.CallbackView.as_view()(request)

        [record] = caplog.records
        assert record.levelno == logging.WARNING
        assert "state" in record.getMessage()
        assert "guess-9" not in record.getMessage()
        assert "state-1" not in record.getMessage()


class TestLoggedError:
    def test_error_is_cut_and_has_no_line_breaks(self, caplog):
        error = "access_denied\r\nFAKE LOG LINE\n" + "x" * 500 + "\u2028tail"
        request = _request(
            "/oidc/callback",
            {"error": error},
            session={"session_next_url": "/dashboard", "session_fail_url": "/error"},
        )

        with caplog.at_level(logging.ERROR, logger=views.__name__):
            response = views.CallbackView.as_view()(request)

        [logged] = [r.getMessage() for r in caplog.records]
        assert logged == ("access_deniedFAKE LOG LINE" + "x" * 500)[:200]
        # The redirect still carries the whole value, URL-encoded.
        assert _query(response["Location"])["error"] == error

    def test_short_error_is_logged_as_is(self, caplog):
        request = _request(
            "/oidc/callback",
            {"error": "access_denied"},
            session={"session_next_url": "/dashboard", "session_fail_url": "/error"},
        )

        with caplog.at_level(logging.ERROR, logger=views.__name__):
            views.CallbackView.as_view()(request)

        assert [r.getMessage() for r in caplog.records] == ["access_denied"]


class TestEndToEnd:
    """
    A full login and logout through the test client, with Keycloak's side played
    by echoing what `oidc/login` and `oidc/logout` sent. The final redirect is the
    same `next` target the flow ended on before `state` was checked.
    """

    @pytest.fixture(autouse=True)
    def _sessions(self, settings):
        settings.MIDDLEWARE = [
            "django.contrib.sessions.middleware.SessionMiddleware",
            "django.contrib.auth.middleware.AuthenticationMiddleware",
        ]
        settings.SESSION_ENGINE = "django.contrib.sessions.backends.cache"

    def _login(self, client):
        start = client.get("/oidc/login", {"next": "/dashboard", "error": "/error"})
        sent = _query(start["Location"])
        callback = {"code": "auth-code", "session_state": "kc"}
        if "state" in sent:
            callback["state"] = sent["state"]
        return client.get("/oidc/callback", callback)

    def _logout(self, client):
        session = client.session
        session["session_id_token"] = "id-token"
        session.save()
        start = client.get("/oidc/logout", {"next": "/dashboard", "error": "/error"})
        # Keycloak appends the `state` it got to `post_logout_redirect_uri`.
        state = _query(start["Location"])["state"]
        return client.get("/oidc/callback", {"state": state})

    def test_login_and_logout_end_on_next(self, user):
        client = Client()

        login = self._login(client)
        assert login.status_code == 302
        assert login["Location"] == "/dashboard"
        assert client.session[SESSION_KEY] == str(user.pk)
        assert user.authenticate_calls[0]["code"] == "auth-code"

        logout = self._logout(client)
        assert logout.status_code == 302
        assert logout["Location"] == "/dashboard"
        assert SESSION_KEY not in client.session

    def test_same_final_target_as_the_flow_without_state(self, user, monkeypatch):
        with monkeypatch.context() as before:
            # Before #161496: no state was stored or checked.
            before.setattr(views, "_state_matches", lambda *a, **kw: True)
            old_client = Client()
            old = (
                self._login(old_client)["Location"],
                self._logout(old_client)["Location"],
            )

        new_client = Client()
        new = (
            self._login(new_client)["Location"],
            self._logout(new_client)["Location"],
        )

        assert old == ("/dashboard", "/dashboard")
        assert new == old

    def test_edited_state_in_the_callback_does_not_sign_in(self, user):
        client = Client()
        start = client.get("/oidc/login", {"next": "/dashboard", "error": "/error"})
        state = _query(start["Location"])["state"]

        response = client.get(
            "/oidc/callback",
            {"code": "auth-code", "session_state": "kc", "state": state + "x"},
        )

        assert response["Location"] == AUTH_STATE_ERROR
        assert SESSION_KEY not in client.session
        assert user.authenticate_calls == []

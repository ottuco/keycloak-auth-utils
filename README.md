# keycloak auth utils

## Installation

### 1. Django/DRF

```bash
pip install keycloak-utils[django]
```

### 2. Django/DRF with synchronization

```bash
pip install keycloak-utils[django-sync]
```

### 3. FastAPI

```bash
pip install keycloak-utils[fastapi]
```

## Usage

### 1. Django/DRF

```python
# authentication.py
from django.contrib.auth import get_user_model
from keycloak_utils.authentication.rest_framework import BaseDRFKCAuthentication

User = get_user_model()


class KeycloakDRFAuthentication(BaseDRFKCAuthentication):
    kc_host = "localhost:8443"
    kc_realm = "your-realm-name"
    kc_algorithms = ["RS256"]
    kc_audience = "account"
    auth_scheme = "Bearer"

    def get_or_create_user(self, claims: dict):
        # override this method to get or create user
        # return User.objects.get_or_create(email=claims["email"])
        return user_instance


# views.py
from rest_framework.views import APIView

class TestView(APIView):
    authentication_classes = [KeycloakDRFAuthentication] # Add authentication class here

    def get(self, request):
        return Response({"message": "Hello, world!"})
```

### 2. FastAPI

```python
# middlewares.py
import typing

from fastapi import Request
from keycloak_utils.authentication.fastapi import BaseFastAPIKCAuthentication
from keycloak_utils.backend.fastapi import FastAPIKeycloakAuthBackend

class BearerAuthBackend(FastAPIKeycloakAuthBackend):
    kc_host = "localhost:8443"
    kc_realm = "test"
    kc_algorithms = ["RS256"]
    kc_audience = "account"
    auth_scheme = "Bearer"


class AuthenticationMiddleware(BaseFastAPIKCAuthentication):
    backends = [BearerAuthBackend]

    def post_process_claims(
            self,
            claims: typing.Optional[dict],
            request: Request,
    ) -> Request:
        # do something with `claims` here
        return request


# main.py
from fastapi import FastAPI

app = FastAPI()

app.add_middleware(AuthenticationMiddleware) # Add middleware here


@app.get("/")
def read_root():
    return {"Hello": "World"}

```
## Example cURL request

```bash
curl --location 'https://localhost:8443/path/to/resource/' \
--header 'Authorization: <AUTH_SCHEME> <JWT_ACCESS_TOKEN>'
```
* Replace the
  * `JWT_ACCESS_TOKEN` with the actual access token.
  * `AUTH_SCHEME` with the actual auth scheme. For example, `Bearer` or `Token` or anything you defined with `auth_scheme` class attribute.

## Token checks

Every token must be signed by the realm's key, carry `exp` (and `aud` when an
audience is set) and come from the expected issuer. The expected issuer (`iss`)
is the URL the library fetches the realm key from:
`https://<kc_host>/auth/realms/<realm>` (a trailing slash in `kc_host` is dropped,
and the host is also accepted in lower case). A token from another realm or another
host is refused with `Invalid issuer` (401 on an API), and a warning in the
`keycloak_utils.utils` log names the expected and the received issuer. On the Django
SSO login (`oidc/callback`) the same refusal sends the user back with the error
`User not found or User is not active`: check that warning first.

When tokens are issued under another name than the host the service uses (for
example the service reaches Keycloak by an internal name), set the issuer
explicitly. It takes one value or a list, and `{realm}` is replaced by the realm.
The setting **replaces** the built issuer, so list every name tokens are issued
under, the `kc_host` one included if tokens also come from it. Spaces around an
item are dropped. Anything other than a string or a list of non-empty strings raises
a `TypeError` that names the setting:

```python
# Django settings
KC_UTILS_KC_ISSUER = [
    "https://sso.example.com/auth/realms/{realm}",
    "https://keycloak.internal/auth/realms/{realm}",
]

# FastAPI (or any backend class)
class BearerAuthBackend(FastAPIKeycloakAuthBackend):
    kc_host = "keycloak.internal"
    kc_realm = "test"
    kc_issuer = "https://sso.example.com/auth/realms/{realm}"
    ...

# A verifier used directly
DjangoTokenVerifier(token, host=..., realm=..., algorithms=..., audience=...,
                    issuer="https://sso.example.com/auth/realms/test")
```

### Realm key refresh and timeouts

The realm public key is cached (Django: `KC_UTILS_KC_PUBLIC_KEY_TTL` seconds, default
600). When a token's signature does not match the cached key, for example after the
realm key was rotated, the verifier fetches the key once more and checks the token
again; an INFO line in the `keycloak_utils.verifier.base` log names the realm. If
the signature still does not match, the token is refused as before (401). Anyone can
send a token with a bad signature, so this fetch happens at most once per realm in
`KC_UTILS_KC_KEY_REFRESH_INTERVAL` seconds (default 60, `0` for no limit; outside
Django the key manager's `refresh_interval`); in between, a bad signature is refused
without a call to Keycloak. Django keeps the limit in its cache, so it holds across
the workers that share the cache; the other managers keep it per process. A token
signed by a key the realm no longer has is refused once the cache holds the new key.

The calls to Keycloak (the realm key, the SSO token request) time out after
`KC_UTILS_KC_CONNECT_TIMEOUT` seconds to connect (default 5) and
`KC_UTILS_KC_READ_TIMEOUT` seconds to read (default 10). A timeout or connection
error raises `PublicKeyNotFound` (key) or the backend's `AuthError` (token request),
so the request fails with a 401 instead of holding the worker. Outside Django the
key manager reads `connect_timeout` and `read_timeout` class attributes.

## Usage Advanced

### 1. Support for multiple authentication classes/backends

#### Django/DRF

```python
# authentication.py
from django.contrib.auth import get_user_model
from keycloak_utils.authentication.rest_framework import BaseDRFKCAuthentication

User = get_user_model()


class KCBearerAuth(BaseDRFKCAuthentication):
    kc_host = "localhost:8443"
    kc_realm = "your-realm-name"
    kc_algorithms = ["RS256"]
    kc_audience = "account"
    auth_scheme = "Bearer"

    def get_or_create_user(self, claims: dict):
        # override this method to get or create user
        # return User.objects.get_or_create(email=claims["email"])
        return user_instance

class KCRandomAuth(BaseDRFKCAuthentication):
    kc_host = "localhost:1234" # using a different KeyCloak host
    kc_realm = "realm-2" # using a different realm
    kc_algorithms = ["RS256"]
    kc_audience = "account"
    auth_scheme = "Random" # This should be unique across all the authentication classes

    def get_or_create_user(self, claims: dict):
        # override this method to get or create user
        # return User.objects.get_or_create(email=claims["email"])
        return user_instance


# views.py
from rest_framework.views import APIView

class TestView(APIView):
    authentication_classes = [KCBearerAuth, KCRandomAuth] # Add authentication class here

    def get(self, request):
        return Response({"message": "Hello, world!"})
```

#### FastAPI
```python
# middlewares.py
import typing

from fastapi import Request
from keycloak_utils.authentication.fastapi import BaseFastAPIKCAuthentication
from keycloak_utils.backend.fastapi import FastAPIKeycloakAuthBackend

class BearerAuthBackend(FastAPIKeycloakAuthBackend):
    kc_host = "localhost:8443"
    kc_realm = "test"
    kc_algorithms = ["RS256"]
    kc_audience = "account"
    auth_scheme = "Bearer"

class RandomAuthBackend(FastAPIKeycloakAuthBackend):
    kc_host = "localhost:1234" # using a different KeyCloak host
    kc_realm = "realm-2" # using a different realm
    kc_algorithms = ["RS256"]
    kc_audience = "account"
    auth_scheme = "Random"

class AuthenticationMiddleware(BaseFastAPIKCAuthentication):
    backends = [BearerAuthBackend, RandomAuthBackend]

    def post_process_claims(
            self,
            claims: typing.Optional[dict],
            request: Request,
    ) -> Request:
        # do something with `claims` here
        return request


# main.py
from fastapi import FastAPI

app = FastAPI()

app.add_middleware(AuthenticationMiddleware) # Add middleware here


@app.get("/")
def read_root():
    return {"Hello": "World"}

```

### 2. Login into Django Using Keycloak SSO.
Add following settings in django app settings.py
```python
KC_UTILS_KC_HOST = "keycloak.sso.com"
KC_UTILS_KC_REALM = "myapp.example.com"
KC_UTILS_KC_ALGORITHMS = ["RS256"]
KC_UTILS_KC_AUDIENCE = "account"
KC_UTILS_AUTH_SCHEME = "Bearer"
KC_UTILS_OIDC_RP_CLIENT_ID = "account"
KC_UTILS_OIDC_RP_CLIENT_SECRET = "client_secret"

ADMIN_URL = "admin"

AUTHENTICATION_BACKENDS = (
    "django.contrib.auth.backends.ModelBackend",
    "keycloak_utils.contrib.django.auth.AuthenticationBackend"
)
```

Add following in urls.py
```python
from django.conf import settings
from django.contrib import admin
from django.urls import include, path


urlpatterns = [
    path("", include("keycloak_utils.contrib.django.urls")),
    path(f"{settings.ADMIN_URL}/", admin.site.urls),
]
```

Start app server and navigate to login url, It will redirect to SSO login page.
```
http://localhost:8000/admin/
```

The backend signs in the Django user whose `username` is the token's
`preferred_username`, and creates it if there is none. Keycloak always sends
usernames lowercased, so a user stored as `Sara.K` is matched ignoring case: the
exact spelling wins if a user has it, and tokens with the
`KC_UTILS_USER_SUPERADMIN_ROLE` role only match exactly. To use the same lookup
in your own authentication class, call
`keycloak_utils.contrib.django.auth.stored_username(claims)`.

#### Redirect targets

`oidc/login`, `oidc/logout` and `oidc/callback` redirect to the `next` and `error`
targets the caller passes in. A target must be a relative path or an absolute URL
on the request's own host. Anything else (another host, `//evil.com`, `javascript:`,
or `http://` on an `https` site) gets `400 Bad Request` naming the parameter, and
the session is left as it was.

If your frontend is served from another host than the API, allow that host:

```python
KC_UTILS_ALLOWED_REDIRECT_HOSTS = ["app.example.com", "localhost:3000"]
```

Each entry is compared exactly with the URL's `host[:port]`: give the port when the
URL has one, and no scheme. A single host may also be given as a string.

"The request's own host" is what Django's `request.get_host()` returns. Behind a
reverse proxy that rewrites `Host`, set `USE_X_FORWARDED_HOST = True` (and
`SECURE_PROXY_SSL_HEADER` for `https`), or list the public host here; otherwise an
absolute URL on your public host is refused. Relative paths always work.

| Setting | Default | Description |
|---|---|---|
| `KC_UTILS_ALLOWED_REDIRECT_HOSTS` | `[]` | Hosts, besides the request's own host, that `next` / `error` may point at. |

**Upgrading:** before this check, any target was followed. Absolute URLs on another
host now get `400` until that host is listed above. Custom schemes such as
`myapp://` are always refused; no setting allows them.

#### OIDC `state`

`oidc/login` sends Keycloak a random `state` (`KC_UTILS_OIDC_RANDOM_SIZE`
characters) and keeps it in the session; `oidc/logout` already did the same for the
logout leg. `oidc/callback` signs the user in, or out, only when the `state` that
comes back matches the stored one, and drops the stored value after one use. A
missing or different `state` redirects to the `error` target with an error, and the
user is not signed in (or, on the logout leg, stays signed in).

**Upgrading:** a login that was started before the upgrade, and comes back after it,
has no stored `state` and ends on the `error` target once; signing in again works.
A login must start at `oidc/login`: a callback for an authorization request your
service builds itself is refused unless it stores the same `state` under
`session_auth_state`.

An `error` callback goes to the `error` target as before, but signs a signed-in user
out only when it carries the `state` of this session's login.

The `error` parameter of a callback is logged with its line breaks removed and cut
to 200 characters. The redirect to the `error` target still carries the full value.

### 3. Permissions Endpoints

The library provides two built-in DRF endpoints for querying permissions.

#### All Permissions (admin only)

Returns all permissions available in the service. Requires `is_staff=True`.

```
GET /permissions/
Authorization: Bearer <token>
```

Response:
```json
["app.add_model", "app.change_model", "app.delete_model", "app.view_model"]
```

#### Role Permissions (authenticated users)

Returns permissions for a specific role the authenticated user belongs to. The role is resolved from the `Active-User-Role` request header first, then falls back to the `?role=` query parameter. Returns `400` if no role is provided.

```
GET /permissions/role/
Active-User-Role: editor
Authorization: Bearer <token>
```

or via query parameter:

```
GET /permissions/role/?role=editor
Authorization: Bearer <token>
```

Response:
```json
["app.add_model", "app.change_model", "app.view_model"]
```

#### Configuration

| Setting | Default | Description |
|---|---|---|
| `KC_UTILS_PERMISSIONS_PAGINATION_CLASS` | `None` | Pagination class for permissions endpoints. Set to a DRF pagination class to enable pagination. |

Example:
```python
# settings.py
from rest_framework.pagination import PageNumberPagination

KC_UTILS_PERMISSIONS_PAGINATION_CLASS = PageNumberPagination
```

## Role templates and seeding (`keycloak_utils.rbac`)

Since 0.21.0 the role-authoring mechanism the Ottu services share lives here. A project
supplies three things and writes no seeder logic of its own:

1. **Manifest content**: which permissions a role may carry, and the rules it leaves out.
2. **Template content**: the standard roles every tenant is seeded with.
3. **A fingerprint model**: the record of what the seeder last wrote to each group.

```python
# myproject/rbac.py
from keycloak_utils.rbac import Manifest, ManifestEntry, RoleTemplate, TemplateRegistry

MANIFEST = Manifest(
    [
        ManifestEntry("refund", "payment.refund", "Refund payments", "...", "Payments"),
        ManifestEntry("inquiry", "payment.inquiry", "Check status", "...", "Payments"),
    ],
    excluded={"internal_sweep": "operator-only; never on a role"},
)
TEMPLATES = TemplateRegistry(
    MANIFEST,
    [RoleTemplate("support", "Support", "Look into payments", ("inquiry",))],
)
```

```python
# myproject/models.py -- the library ships no models and no migrations
class SeededRole(models.Model):
    group = models.OneToOneField("auth.Group", on_delete=models.CASCADE)
    template_key = models.CharField(max_length=150)
    fingerprint = models.CharField(max_length=64)
    detached = models.BooleanField(default=False)
```

```python
from keycloak_utils.rbac.django import RoleSeeder

seeder = RoleSeeder(TEMPLATES, "myproject.SeededRole")
seeder.seed_all()             # {"support": SeedOutcome.CREATED, ...}
seeder.reset_to_template(group)
```

Each run reports one of seven outcomes per template: `created`, `upgraded` (an untouched
group gets the template's new composition), `upgraded_awaiting_approval` (upgraded except
for additions the project's guard holds; see below), `unchanged`, `detached` (the group was edited,
so it is never written again until reset), `skipped_detached`, and `skipped_foreign` (a
group of that name existed before the seeder did, so it is the tenant's). Seeding makes
no Keycloak call, so it works with Keycloak switched off.

The completeness gate keeps the manifest honest. Call it from the project's own test
suite, against its own rule registry:

```python
from bridgekeeper import perms
from keycloak_utils.rbac import assert_complete

def test_every_rule_has_a_manifest_decision():
    assert_complete(MANIFEST, perms)
```

`on_created` runs after the seed's own transaction, so it may call an identity provider.
`reset_to_template` raises `UnknownTemplateError` for a role whose template is
no longer in the registry.

`RoleSeeder` takes an optional `reset_guard` (a `ResetGuard`) so a project with an approval
flow can refuse removals on a reset and route sensitive additions through that flow
instead of writing them. Both a reset and an upgrade ask it about additions: a release
that adds a gated permission to a template reaches untouched roles only through the
project's checker. Creating a role is not gated, being the platform's baseline, and an
upgrade does not ask about removals, since narrowing a template is the operator's call.
A role with such an addition outstanding stays detached; nothing in the library watches
for the approval, so the project calls `seeder.reattach_if_at_parity(group)` once it has
attached the permission.

A project whose roles are composed in Django sets `KC_UTILS_SYNC_AUTHORIZATION = False`.
Every `sync_keycloak` routine then writes no Authorization Services object: role sync
pushes names only, `-migrate-permissions` does nothing, and a new private client is
created with authorization off. Clients that already exist are not changed: one that has
Authorization Services keeps it, with its policies and resources, until it is turned off
in Keycloak.

## Release notes

### Unreleased

* **The Celery sync task carries no Keycloak admin credential** (#161495).
  `sync_keycloak -delegate-celery` sends `(classpath, *args)` with `realm_name` as a
  keyword; the worker signs in with its own `KC_UTILS_KC_SERVER_URL` and
  `KC_UTILS_KC_ADMIN_*` settings, which must now be set on the worker. `--server-url`
  and `--admin-*` given on the command line no longer reach the worker (the command
  logs a warning when they differ from the settings). Synchronous mode is unchanged.
  Upgrade the workers before, or together with, the processes that send the task: an
  older worker cannot run the new message.
* For this release only, the task still accepts the old leading `kc_admin_config`
  argument: it logs that the argument is deprecated and its password ignored, and uses
  only its `realm_name`.
* **The task runs only allowed classes.** The library's own sync routines, plus the
  paths in the new setting `KC_UTILS_SYNC_ALLOWED_CLASSES`. Any other class path raises
  `SyncClassNotAllowed` and is logged, before anything is imported.
* **Security fix — the realm key is fetched again on a bad signature** (#161494).
  After a realm key rotation, a token signed by the new key now passes at once
  (one extra key fetch) instead of getting 401 until the cache expires, and a token
  signed by the old key is refused once the new key is cached. A second signature
  failure is a normal 401. This applies to `DjangoTokenVerifier`,
  `FastAPITokenVerifier` and `AsyncFastAPITokenVerifier`.
* A bad signature fetches the key at most once per realm in
  **`KC_UTILS_KC_KEY_REFRESH_INTERVAL`** seconds (default 60), so forged tokens
  cannot make a call to Keycloak each. A real key rotation that falls inside the
  interval after such a fetch is picked up when the interval ends.
* `DjangoKeyManager.clear_cache` now deletes the cached key (it did nothing), so
  `get_key(force=True)` really fetches a new one.
* The Django key cache TTL drops from 1 day to **10 minutes**, set by the new setting
  **`KC_UTILS_KC_PUBLIC_KEY_TTL`**. The async FastAPI manager keeps its own TTL.
* The realm key request and the SSO token request time out: new settings
  **`KC_UTILS_KC_CONNECT_TIMEOUT`** (default 5 s) and **`KC_UTILS_KC_READ_TIMEOUT`**
  (default 10 s). A timeout or connection error raises `PublicKeyNotFound` / the
  backend's `AuthError` (401) instead of blocking the worker.
* A signature failure raises the new `JWTSignatureError`, a subclass of
  `JWTDecodeError`, so existing `except JWTDecodeError` code is unchanged.
* `BaseTokenVerifier.get_claims` is no longer wrapped in `lru_cache`, which kept up
  to 128 verifiers, each holding an access token, alive for the process lifetime.
* **Upgrade notes:** a service with a token that no realm key signed now makes one
  key request to Keycloak per such token. Tests that assert the exact
  `requests.get(url)` call of the key fetch must expect `timeout=(5, 10)`.
* **OIDC `state` on the login leg (#161496).** `oidc/login` stores a random `state`
  in the session and sends it; `oidc/callback` requires it to match on the code leg
  and on the logout leg, and clears it after use. A missing or different `state`
  ends on the `error` target and does not sign in. Logins in flight during the
  upgrade fail once. See "OIDC `state`" above.
* **An `error` callback without the login's `state` no longer signs the user out**: a
  link to `oidc/callback?error=x` used to end the session of whoever opened it.
* **The logged callback `error` is cut to 200 characters with line breaks removed**,
  so a caller cannot forge log lines through it.

### 0.22.0

* **Security fix — tokens must expire and come from the expected issuer** (#161493).
  `verify_token` now requires the `exp` claim, so a token without one is refused.
  The token verifiers also check `iss`: by default it must be
  `https://<kc_host>/auth/realms/<realm>`, the same URL the realm key is fetched
  from, so a token of another realm (or another host) signed for the same audience
  is no longer accepted. A refused issuer is logged with the expected and the
  received value, never the token.
* New setting **`KC_UTILS_KC_ISSUER`** (default unset), and `kc_issuer` on a backend
  class or `issuer=` on a verifier: the accepted issuer, one value or a list, with
  `{realm}` replaced by the realm. Use it when Keycloak issues tokens under another
  name than the host the service uses.
* `verify_token` takes a new optional `issuer` argument; without it the issuer is
  not checked, as before.
* A backend with its own `verifier` class keeps working: `issuer` is passed to it only
  when `kc_issuer` is set. Such a class must check `iss` itself: the new check is in
  the library's verifiers.
* **Upgrade on purpose:** before you bump, compare the `iss` of a normal token with
  `https://<KC_UTILS_KC_HOST>/auth/realms/<realm>`. If they differ (Keycloak reached
  under more than one name), set `KC_UTILS_KC_ISSUER` in the same deploy, or every
  request gets `401 Invalid issuer`.
  * `KC_UTILS_KC_ISSUER` is a Django setting. A service that builds its settings
    from environment variables must read it there itself (for example
    `KC_UTILS_KC_ISSUER = env.list("KC_UTILS_KC_ISSUER", default=[])`) before an
    operator can set it on a server.
  * Back-channel logout tokens checked with `DjangoTokenVerifier` go through the same
    `iss` check. Keycloak stamps a logout token with the issuer the session signed in
    under, so that name must be in `KC_UTILS_KC_ISSUER` too, or the logout is refused.
  * Tests that sign their own tokens (logout tokens included) must add `exp`.
    Real Keycloak tokens, logout tokens included, always carry it.
  * On the Django SSO login a refused issuer shows as `User not found or User is
    not active`, not as a 401; the warning in the `keycloak_utils.utils` log
    names the issuer.

### 0.21.3

* **`sync_keycloak` leaves the realm's event listeners alone.** It no longer empties
  them during a sync and writes them back afterwards. That existed to stop the sync's
  changes looping back through Keycloak's RabbitMQ publishing, which Keycloak no longer
  does. Now a sync makes no realm-level writes for listeners, sign-ins during a sync
  are still recorded, and listeners a realm has (such as `sentry`) are never
  overwritten.

### 0.21.2

* **Auth — sign in to the existing Django user whose username differs only in case.**
  The SSO backend now matches the token's `preferred_username` against the stored
  username ignoring case, so a user saved as `Sara.K` is no longer duplicated when
  Keycloak sends `sara.k`. An exact-spelling match wins; tokens carrying
  `KC_UTILS_USER_SUPERADMIN_ROLE` match exactly only, so a privileged token can never
  land on a look-alike row. Reusable as
  `keycloak_utils.contrib.django.auth.stored_username(claims)`.
* **`KC_UTILS_ALLOWED_REDIRECT_HOSTS` now also accepts a single host as a string**, not
  only a list. A refused redirect target now names the setting in the warning log, and
  the README documents the behavior behind a reverse proxy (`USE_X_FORWARDED_HOST` /
  `SECURE_PROXY_SSL_HEADER`).

### 0.21.1

* **Security fix — open redirect in the OIDC views.** `oidc/login`, `oidc/logout`
  and `oidc/callback` now validate the `next` / `error` redirect targets with
  Django's `url_has_allowed_host_and_scheme`, both where they are stored and again
  where they are used. A target must be a relative path or an absolute URL on the
  request's own host (or a host listed in the new setting below); anything else —
  another host, `//evil.com`, `javascript:`, or `http://` on an `https` site — is
  refused with `400`, and the session is left untouched.
* New setting **`KC_UTILS_ALLOWED_REDIRECT_HOSTS`** (default `[]`): extra hosts the
  `next` / `error` targets may point at, e.g. a frontend served from another domain
  than the API.
* **Breaking for cross-host consumers:** a consumer that passes an absolute `next` /
  `error` URL on a *different* host now gets `400` until that host is added to
  `KC_UTILS_ALLOWED_REDIRECT_HOSTS`. Relative paths and same-host URLs are
  unaffected.

### 0.21.0

* **Dropped Python 3.9.** The minimum supported version is now Python 3.10, and the test
  matrix runs 3.10–3.12 (Python 3.9 reached end of life in October 2025).
* New `keycloak_utils.rbac` package: manifest, completeness gate, role templates, the
  pure seed decision, and `RoleSeeder` for Django.
* **Behaviour change:** `KeycloakPredefinedRole` no longer replaces the permissions of an
  existing group on every run, which silently removed whatever an administrator had added.
  * Set `KC_UTILS_SEEDED_ROLE_MODEL = "app_label.Model"` to get drift-aware seeding: an
    untouched group is upgraded, an edited one is detached and left alone.
  * Without that setting, a group the routine creates is still filled, but an existing
    group is never modified; a warning names it.
  * Projects whose predefined groups were created by an earlier version should run
    `sync_keycloak -adopt-predefined-groups` once (`KeycloakPredefinedRoleAdoption`, or
    `KeycloakPredefinedRole(adopt_existing=True)`). It records a group that still
    matches the provider exactly, so upgrades reach it from then on. Until then such a
    group is skipped with a warning. The adoption refuses to run without
    `KC_UTILS_SEEDED_ROLE_MODEL`.
  * This includes an existing group with no permissions at all, such as one a login
    created for a realm role before the first sync. Earlier versions filled it on the
    next run; it now stays empty, with the same warning, until it is given its
    permissions by hand.
  * The Keycloak push now carries what each predefined Django group holds, not the
    provider's list, so an edited group and its Keycloak policies stay in step.
* `KeycloakRole(sync_authorization=False)` and the new `KeycloakRoleName` push role
  names only: no authorization scope, permission or policy is written, and the
  role-permissions mapper is left alone. `KeycloakRole`'s default behaviour is unchanged.
* `KC_UTILS_SYNC_AUTHORIZATION` (default `True`): `False` makes every sync routine skip
  Authorization Services, including `sync_keycloak -migrate-groups`,
  `-migrate-permissions`, `-migrate-predefined-groups` and `-migrate-base`.
* A `RoleSeeder` upgrade writes through its `reset_guard`, so gated additions are requested
  rather than attached; the new outcome `upgraded_awaiting_approval` reports a role that
  is waiting, and it stays detached until `reattach_if_at_parity`.

## Test

```bash
# Install the dependencies
pip install .[test]

# Run tests
python -m pytest
```

## Release
```bash
# do a dry-run first -
bump2version --dry-run --verbose [major|minor|patch]

# if everything looks good, run the following command to release
bump2version --verbose [major|minor|patch]

# push the changes to remote
git push origin main --tags
```


# Keycloak Utils Configuration and Usage Guide

This document outlines the necessary configuration changes for the Keycloak utilities and provides examples for syncing and consuming data in the application. The configuration section explains why each setting is needed and its default value. The usage examples demonstrate the two primary states of using the package: sync and consume.

---

## **Configuration Settings**

These environment variables are required for integrating Keycloak utilities into your application. Each variable serves a specific purpose in ensuring smooth communication between your application and the Keycloak server.

### **Key Configuration Variables**

| Environment Variable           | Default Value             | Description                                                                                                   |
|--------------------------------|---------------------------|---------------------------------------------------------------------------------------------------------------|
| `KC_UTILS_KC_SERVER_URL`       | ``                        | The base URL of the Keycloak server. Required for making API requests.                                        |
| `KC_UTILS_KC_REALM`            | `syncertest.ottu.dev`     | The realm used to manage users, groups, and roles.                                                            |
| `KC_UTILS_KC_CLIENT_ID`        | `payout`                  | The client ID registered in the Keycloak realm.                                                               |
| `KC_UTILS_KC_CLIENT_SECRET`    | ``                        | The client secret used for authentication.                                                                    |
| `KC_UTILS_KC_ADMIN_USER`       | ``                        | Admin username for Keycloak.                                                                                  |
| `KC_UTILS_KC_ADMIN_PASSWORD`   | ``                        | Admin password for authentication.                                                                            |
| `KC_UTILS_KC_ADMIN_REALM`      | `master`                  | The admin realm where management operations are performed.                                                    |
| `KC_UTILS_KC_ADMIN_ID`         | `admin-cli`               | The admin client ID used for administrative tasks.                                                            |
| `RABBITMQ_URL`                 | ``                        | The RabbitMQ url.                                                                                             |
| `KC_UTILS_CREATE_QUEUES`       | `{}`                      | The dictionary of queues that needs to be created keys are types, values are lists of queue names.            |
| `KC_UTILS_CONSUMER_QUEUES`     | `{}`                      | The dictionary of queues that needs to be created and synced keys are types, values are lists of queue names. |
| `KC_UTILS_MESSAGE_MAX_RETRIES` | `10`                      | Integer defining the maximum rertries of a failed message before discpose, defaults to `10`                   |
| `KC_UTILS_KC_PUBLIC_KEY_TTL`   | `600`                     | Seconds the realm public key stays in the Django cache. A bad signature fetches the key again in any case.    |
| `KC_UTILS_KC_KEY_REFRESH_INTERVAL` | `60`                  | Seconds between two key fetches that a bad token signature may cause, per realm. `0` turns the limit off.     |
| `KC_UTILS_KC_CONNECT_TIMEOUT`  | `5`                       | Seconds to connect to Keycloak (realm key, SSO token request).                                                |
| `KC_UTILS_KC_READ_TIMEOUT`     | `10`                      | Seconds to wait for Keycloak's answer (realm key, SSO token request).                                         |
| `KC_UTILS_PREDEFINED_ROLES_PROVIDER` | ``                      |String pointing to the resolver responsible of returning predefined roles to kc_lib, Should be set or else lib will raise an error if predefined roles sync class is called|
| `KC_UTILS_SYNC_ALLOWED_CLASSES` | `[]`                     | Dotted paths of a project's own sync classes the Celery sync task may run, besides the library's routines. |

### **Why These Settings Are Necessary**

- **`KC_UTILS_KC_SERVER_URL`:** This is the entry point for all Keycloak operations, allowing the application to connect to the correct Keycloak instance.
- **`KC_UTILS_KC_REALM`:** Realms isolate different user bases and configurations. Using a specific realm ensures the application operates within the intended scope.
- **`KC_UTILS_KC_CLIENT_ID` and `KC_UTILS_KC_CLIENT_SECRET`:** These credentials authenticate the application to perform operations on behalf of the specified client.
- **`KC_UTILS_KC_ADMINRABBITMQ_URL_*`:** These settings provide administrative access to manage users, roles, and permissions in the Keycloak server.

---

### **Installed Apps Configurations**

`"keycloak_utils.contrib.django"` should be added to the list of shared installed apps in order to be able to use the predefined commands directly.


## **Usage Examples**

### **1. Syncing Keycloak Roles, Users, and Permissions**
The `sync` command synchronizes Keycloak roles, users, and permissions with your Django application. Below is an example command and a description of its options.
#### **example command file**
```python
import logging

from django.core.management.base import BaseCommand
from keycloak import KeycloakConnectionError

from keycloak_utils.sync.kc_admin import kc_admin
from keycloak_utils.utils import schema_based

from ...conf import (
    KC_UTILS_KC_ADMIN_ID,
    KC_UTILS_KC_ADMIN_PASSWORD,
    KC_UTILS_KC_ADMIN_REALM,
    KC_UTILS_KC_ADMIN_USER,
    KC_UTILS_KC_REALM,
    KC_UTILS_KC_SERVER_URL,
)

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = "Sync Keycloak roles to Django groups and assign permissions"
    desired_models_perms_map = {}
    kc_admin_config = {}
    clients = {}
    perms = {}
    realm_name = ""

    sync_routines = {
        "migrate_base": {
            "classpath": "keycloak_utils.sync.django.core.KeycloakBase",
            "extra_args": lambda self: [self.realm_name, self.clients],
            "requires_await": True,
        },
        "migrate_groups": {
            "classpath": "keycloak_utils.sync.django.core.KeycloakRole",
            "extra_args": lambda self: [],
        },
        "migrate_users": {
            "classpath": "keycloak_utils.sync.django.core.KeycloakUser",
            "extra_args": lambda self: [],
        },
        "migrate_permissions": {
            "classpath": "keycloak_utils.sync.django.core.KeycloakPermission",
            "extra_args": lambda self: [self.perms],
            "soft_time_limit": 1000,
        },
        "migrate_predefined_groups" :{
            "classpath": "keycloak_utils.sync.django.core.KeycloakPredefinedRole",
            "extra_args": lambda self: [],
            "soft_time_limit": 1000,
        }
    }

    def add_arguments(self, parser):
        parser.add_argument(
            "-migrate-groups",
            action="store_true",
            help="Run KeycloakRole routine",
            default=False,
        )

        parser.add_argument(
            "-migrate-users",
            action="store_true",
            help="Migrate users from Django to Keycloak",
            default=False,
        )
        parser.add_argument(
            "-migrate-permissions",
            action="store_true",
            help="Migrate permissions from Django to Keycloak",
            default=False,
        )
        parser.add_argument(
            "-migrate-base",
            action="store_true",
            help="Migrate base from Django to Keycloak",
            default=False,
        )
        parser.add_argument(
            "-migrate-predefined-groups",
            action="store_true",
            help="Migrate predefined roles from Django to Keycloak",
            default=False,
        )
        parser.add_argument(
            "-delegate-celery",
            action="store_true",
            help="Determines if Celery is configured in project to delegate tasks to.",
            default=False,
        )
        parser.add_argument(
            "--server-url",
            type=str,
            help="Keycloak server URL (overrides environment variable)",
            default=KC_UTILS_KC_SERVER_URL,
        )
        parser.add_argument(
            "--admin-username",
            type=str,
            help="Keycloak admin ID (overrides environment variable)",
            default=KC_UTILS_KC_ADMIN_USER,
        )
        parser.add_argument(
            "--admin-secret",
            type=str,
            help="Keycloak admin secret (overrides environment variable)",
            default=KC_UTILS_KC_ADMIN_PASSWORD,
        )
        parser.add_argument(
            "--realm-name",
            type=str,
            help="Keycloak realm name (overrides environment variable)",
            default=KC_UTILS_KC_REALM,
        )
        parser.add_argument(
            "--admin-id",
            type=str,
            help="Keycloak realm name (overrides environment variable)",
            default=KC_UTILS_KC_ADMIN_ID,
        )
        parser.add_argument(
            "--admin-realm",
            type=str,
            help="Keycloak realm name (overrides environment variable)",
            default=KC_UTILS_KC_ADMIN_REALM,
        )
        parser.add_argument(
            "--public-clients",
            nargs="+",
            type=str,
            required=False,
            help="List of clients to create in the specified realm.",
        )
        parser.add_argument(
            "--private-clients",
            nargs="+",
            type=str,
            required=False,
            help="List of clients to create in the specified realm.",
        )

    def _validate_options(self, options): ...

    @schema_based
    def handle(self, *args, **options):
        self._validate_options(options)
        self.perms = (
            self.desired_models_perms_map if self.desired_models_perms_map else {}
        )

        self.clients = {
            "private": options["private_clients"],
            "public": options["public_clients"],
        }

        self.kc_admin_config = {
            "server_url": options["server_url"],
            "username": options["admin_username"],
            "password": options["admin_secret"],
            "client_id": options["admin_id"],
            "user_realm_name": options["admin_realm"],
        }

        self.realm_name = options["realm_name"]

        handler_routine = (
            self.async_handle if options["delegate_celery"] else self.sync_handle
        )
        handler_routine(options)

    def sync_handle(self, options):
        try:
            kc_admin.initialize(**self.kc_admin_config)
        except KeycloakConnectionError as e:
            logger.error(
                "unsuccessful connection attempt to server please make sure that keycloak is running on provided url and verify provided credentials",
            )
            return

        kc_admin.connection.realm_name = options["realm_name"]

        for option, config in self.sync_routines.items():
            if options.get(option):
                module_path, class_name = config["classpath"].rsplit(".", 1)
                module = __import__(module_path, fromlist=[class_name])
                sync_class = getattr(module, class_name)
                extra_args = config["extra_args"](self)
                sync_instance = sync_class(*extra_args)
                sync_instance.run_routine()

    def async_handle(self, options):
        TASK = "keycloak_utils.sync.run_sync_routine_by_class_name"
        from celery import current_app

        for option, config in self.sync_routines.items():
            if options.get(option):
                task_args = [config["classpath"]] + config["extra_args"](self)
                task = current_app.send_task(
                    TASK,
                    args=tuple(task_args),
                    kwargs={"realm_name": options["realm_name"]},
                    soft_time_limit=config.get("soft_time_limit"),
                )

                logger.info(
                    f"Keycloak {config['classpath'].split('.')[-1]} sync routine is delegated successfully."
                )

                if config.get("requires_await"):
                    task.get()
                    logger.info(
                        f"Keycloak {config['classpath'].split('.')[-1]} sync routine is complete."
                    )

 ```
#### **DESIRED_MODELS_PERMS_MAP example**
override this value in order to pass the models and their desired perms that needs to be synced, defaults to all models and default perms
```python
CREATE = "add"
READ = "view"
UPDATE = "change"
DELETE = "delete"
CUSTOM = "custom"

CRUD_PERMISSIONS = [CREATE, READ, UPDATE, DELETE]

DESIRED_MODELS_PERMS_MAP = {
    "source.payoutsource": CRUD_PERMISSIONS,
    "account.merchantaccount": CRUD_PERMISSIONS,
    "approvify.approvalflow": CRUD_PERMISSIONS,
    "approvify.policyconfig": CRUD_PERMISSIONS,
    "approvify.resourcepolicy": CRUD_PERMISSIONS,
    "beneficiary.beneficiary": CRUD_PERMISSIONS,
    "beneficiary.beneficiaryaccount": CRUD_PERMISSIONS,
    "payout.payoutintent": [CREATE, UPDATE, DELETE],
    "approvify.sanction": [READ, UPDATE],
}

```
key is uniformed as {appname.modelname} and value is the set of permissions to sync
#### **example command:**
```bash
python manage.py sync_keycloak \
    --realm-name "synctest.ottu.dev" \
    --private-clients payout estate core \
    --public-clients frontend publictest \
    -migrate-groups \
    -migrate-users \
    -migrate-base \
    -migrate-permissions \
    -migrate-predefined-groups \
    -migrate-role-perms-mapper
```


#### **Options:**
- `-migrate-base`: Creates Keycloak realm and initialize it's base data.
- `-migrate-groups`: Synchronize Keycloak roles to Django groups. Also updates the role-permissions protocol mapper on the frontend client.
- `-migrate-users`: Migrate users from Django to Keycloak.
- `-migrate-permissions`: Migrate permissions from Django to Keycloak.
- `--migrate-predefined-groups`: Migrate predefined roles from Django to Keycloak.
- `-adopt-predefined-groups`: The same, and records the existing predefined groups that still match the provider. Run once when adopting `KC_UTILS_SEEDED_ROLE_MODEL`.
- `-migrate-role-perms-mapper`: Sync the role-permissions protocol mapper to the frontend client (can be run standalone).
- `-delegate-celery`: Delegates the task to a celery worker. The worker connects with its
  own `KC_UTILS_KC_SERVER_URL` and `KC_UTILS_KC_ADMIN_*` settings: `--server-url` and the
  `--admin-*` options do not reach it.
- `--realm-name`: Specify the Keycloak realm to operate on.
- `--clients`: Specify the clients that needs to be created noting that core and frontend are created by default

#### **celery task conf**
```python
current_app.send_task(
    "keycloak_utils.sync.run_sync_routine_by_class_name",
    args=(
        "keycloak_utils.sync.django.core.{class_name}",
        *args,
    ),
    kwargs={"realm_name": realm_name},
    soft_time_limit=1000,
)
```
**args are:**
- **classpath**: the dotted path of the sync class to run. The task runs only the
  library's routines (`KeycloakBase`, `KeycloakPermission`, `KeycloakRole`,
  `KeycloakRoleName`, `KeycloakRolePermsMapper`, `KeycloakPredefinedRole`,
  `KeycloakPredefinedRoleAdoption`, `KeycloakUser`, all under
  `keycloak_utils.sync.django.core`) and the paths listed in
  `KC_UTILS_SYNC_ALLOWED_CLASSES`. Any other path raises `SyncClassNotAllowed` and is
  logged; nothing is imported.
- **realm_name** (keyword): the realm to sync.

No credential is sent. The worker signs in to Keycloak with its own
`KC_UTILS_KC_SERVER_URL` and `KC_UTILS_KC_ADMIN_*` settings, so set them on the worker.

- **args**: are arguments needed for class to function correctly
  - for base it's the clients that needs to be created those are passed via cli argvs
  - for permissions it's the permissions that need to be created these are overrides of `desired_models_perms_map` if not passed all permissions inside the microservice will be synced, including django's default ones

### **2. Role-Permissions Protocol Mapper**

The `ProtocolMapperMixin` adds a hardcoded claim (`role_permissions`) to the **frontend** client's access token. The claim contains a JSON map of all roles and their permissions, keyed by microservice name.

#### **Token claim structure:**
```json
{
  "role_permissions": {
    "payout": {
      "admin": ["add_payment", "view_payment", "change_payment"],
      "viewer": ["view_payment"]
    },
    "estate": {
      "manager": ["add_property", "change_property"]
    }
  }
}
```

Each microservice publishes its own key (based on `KC_UTILS_KC_CLIENT_ID`) when it runs the sync. Other services' entries are preserved.

#### **How it runs:**

| Trigger | What happens |
|---|---|
| `manage.py sync_keycloak -migrate-role-perms-mapper` | Standalone sync of the mapper to the frontend client |
| `manage.py sync_keycloak -migrate-groups` | Mapper auto-updates after all roles and permissions are synced |
| Consumer receives a permission event (create/update) | Mapper auto-updates after group permissions are modified |
| Consumer receives a role delete event | Mapper auto-updates after the group is deleted |

#### **Example standalone command:**
```bash
python manage.py sync_keycloak \
    --realm-name "myapp.example.com" \
    --private-clients payout \
    -migrate-role-perms-mapper
```

#### **How the frontend uses it:**
The access token already contains the user's roles in `realm_access.roles` or `resource_access.{client}.roles`. The frontend cross-references these with the `role_permissions` claim to determine the user's effective permissions per microservice.

### **3. Consumer**
The `consumer` command starts a consumer that receives keycloak events and handles them accordingly
#### **example command:**
```bash
python manage.py run_consumer
```
this command needs to register each queue to the consumer and will init the queue registery with the settings queue is KC_UTILS_KC_REALM_NAME env var is set

#### **example command file**
```python
import signal
import sys
import logging

from django.core.management.base import BaseCommand
from keycloak_utils.consumer.core import EventConsumer

logger = logging.getLogger(__name__)


class Command(BaseCommand):
    help = "Run the Keycloak event consumer"

    def add_arguments(self, parser):
        parser.add_argument(
            "--users-queues",
            nargs="*",
            default=[],
            help="Space-separated list of user queues (e.g., user_queue1 user_queue2).",
        )
        parser.add_argument(
            "--payment-queues",
            nargs="*",
            default=[],
            help="Space-separated list of payment queues (e.g., payment_queue1 payment_queue2).",
        )
        parser.add_argument(
            "--general-queues",
            nargs="*",
            default=[],
            help="Space-separated list of general queues (e.g., general_queue1 general_queue2).",
        )
        parser.add_argument(
            "--users-consumer-queues",
            nargs="*",
            default=[],
            help="Space-separated list of user queues (e.g., user_queue1 user_queue2).",
        )
        parser.add_argument(
            "--payment-consumer-queues",
            nargs="*",
            default=[],
            help="Space-separated list of payment queues (e.g., payment_queue1 payment_queue2).",
        )
        parser.add_argument(
            "--general-consumer-queues",
            nargs="*",
            default=[],
            help="Space-separated list of general queues (e.g., general_queue1 general_queue2).",
        )

    queues_reg = []

    def handle(self, *args, **options):
        create_queues = {
            "users": options["users_queues"],
            "payment": options["payment_queues"],
            "general": options["general_queues"],
        }

        consumer_queues = {
            "users": options["users_consumer_queues"],
            "payment": options["payment_consumer_queues"],
            "general": options["general_consumer_queues"],
        }

        consumer = EventConsumer()

        consumer.register_queue(create_queues, queue_status="create")
        consumer.register_queue(consumer_queues, queue_status="sync")

        for queue in self.queues_reg:
            consumer.register_queue(*queue)

        consumer.establish_connection()

        def signal_handler(signum, frame):
            self.stdout.write(
                self.style.WARNING("Received shutdown signal. Stopping consumers...")
            )
            consumer.stop()
            sys.exit(0)

        signal.signal(signal.SIGTERM, signal_handler)
        signal.signal(signal.SIGINT, signal_handler)

        self.stdout.write(self.style.SUCCESS("Starting Keycloak event consumer"))
```
#### **queue registration examples**
##### a. override queue_reg in consumer class
first val is name second is routing key third is create or consume
```python
queues_reg = [
    ("users.queuereg_ottu_dev", "eventbus.users.queuereg_ottu_dev", "create"),
    ("users.queuereg2_ottu_dev", "eventbus.users.queuereg2_ottu_dev", "sync"),
]
```
##### b. define env vars in microservice settings
create queues
```python
KC_UTILS_CREATE_QUEUES = env.dict(
    "KC_UTILS_CREATE_QUEUES",
    default={
        "users": ["synctestenvar_ottu_dev"],
        "payment": ["payenvar_ottu_dev"],
    },
)
```
consumer sync queues
```python
KC_UTILS_CONSUMER_QUEUES = env.dict(
    "KC_UTILS_CONSUMER_QUEUES",
    default={
        "general": ["users"],
    },
)
```
##### c. override queue_reg in consumer class
for create queues
```bash
python manage.py run_consumer --general-queues testdemo --payment-queues paymenttestdemo --users-queues userstestdemo testdemo
```
for consumer queues add consumer to the option eg:
```bash
python manage.py run_consumer --users-consumer-queues userstestdemo testdemo
```

#### **example command:**
```bash
python manage.py run_consumer
```
this needs to be run in each microservice and make sure to pass the KC_UTILS_KC_CLIENT_ID env var that specifies which microservice it is run on to pickup only according events
override the queues_reg to define custom values where first arg is queue name second is routing key and third if sync or create

#### **adding your custom handler for custom events**
```python
class EventTypeStrategyClassFactory(BaseEventStrategyFactory):
    event_map = {
        "payment": PaymentEventStrategyFactory,
        "kc": KCEventStrategyFactory,
    }
```
this class's event_map needs to be updatesd with the key of the event and the value the class that shouldbe defined to handle such event
### **4. APIVIEW EventHandler **
#### **example view file**
```python
import logging

from drf_spectacular.types import OpenApiTypes
from drf_spectacular.utils import OpenApiExample, extend_schema
from rest_framework import status
from rest_framework.response import Response
from keycloak_utils.consumer.core import EventHandler
from rest_framework.views import APIView

logger = logging.getLogger(__name__)


class ConsumerAPIView(APIView):
    @extend_schema(
        summary="Post JSON data to ConsumerAPI",
        description="This endpoint accepts a JSON payload and processes it.",
        request={
            "application/json": {
                "type": "object",
                "properties": {},
            }
        },
        responses={
            200: OpenApiTypes.OBJECT,
            400: OpenApiTypes.OBJECT,
        },
        examples=[
            OpenApiExample(
                name="Valid Request Example",
                description="A sam  ple payload for the API",
                value={},
            ),
        ],
    )
    def post(self, request, *args, **kwargs):
        event_data = request.data
        try:
            processed = EventHandler.process_message(event_data)
            if processed:
                return Response(
                    f"processed event {event_data} successfully!",
                    status=status.HTTP_200_OK,
                )
            return Response(
                f"processing event {event_data} failed please check logs!",
                status=status.HTTP_400_BAD_REQUEST,
            )
        except Exception as e:
            return Response(
                {"status": "error", "message": f"Failed to connect {e}"},
                status=status.HTTP_500_INTERNAL_SERVER_ERROR,
            )

```
this creates an apiview that accepts the event data as decoded json format for the app to handle in case of client having a low spec machine that doesnt support consumers

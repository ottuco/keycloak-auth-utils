from __future__ import annotations

from django.conf import settings

KC_UTILS_KC_HOST: str = getattr(settings, "KC_UTILS_KC_HOST", "")
KC_UTILS_KC_REALM: str = getattr(settings, "KC_UTILS_KC_REALM", "")
KC_UTILS_KC_ALGORITHMS: list[str] = getattr(
    settings,
    "KC_UTILS_KC_ALGORITHMS",
    ["RS256"],
)
KC_UTILS_KC_AUDIENCE: str = getattr(settings, "KC_UTILS_KC_AUDIENCE", "")
# Accepted token issuer ("iss"), one string or a list; "{realm}" is replaced by the
# realm. Empty: https://<KC host>/auth/realms/<realm>, the URL the key comes from.
# Set it when tokens are issued under another name than the host the service uses.
KC_UTILS_KC_ISSUER: str | list[str] | None = getattr(
    settings,
    "KC_UTILS_KC_ISSUER",
    None,
)
KC_UTILS_AUTH_SCHEME: str = getattr(settings, "KC_UTILS_AUTH_SCHEME", "Bearer")
# Seconds the realm public key stays in the Django cache. A token whose signature
# does not match the cached key fetches the key once more in any case.
KC_UTILS_KC_PUBLIC_KEY_TTL: int = getattr(settings, "KC_UTILS_KC_PUBLIC_KEY_TTL", 600)
# Seconds between two such fetches per realm; 0 turns the limit off.
KC_UTILS_KC_KEY_REFRESH_INTERVAL: float = getattr(
    settings,
    "KC_UTILS_KC_KEY_REFRESH_INTERVAL",
    60,
)
# Timeouts in seconds for the calls to Keycloak (public key, SSO token request).
KC_UTILS_KC_CONNECT_TIMEOUT: float = getattr(
    settings,
    "KC_UTILS_KC_CONNECT_TIMEOUT",
    5,
)
KC_UTILS_KC_READ_TIMEOUT: float = getattr(settings, "KC_UTILS_KC_READ_TIMEOUT", 10)

KC_UTILS_OIDC_AUTHORIZATION_URL: str = getattr(
    settings,
    "KC_UTILS_OIDC_AUTHORIZATION_URL",
    "",
)
if not KC_UTILS_OIDC_AUTHORIZATION_URL:
    KC_UTILS_OIDC_AUTHORIZATION_URL = (
        f"https://{KC_UTILS_KC_HOST}/auth/realms/"
        f"{KC_UTILS_KC_REALM}/protocol/openid-connect/auth"
    )

KC_UTILS_OIDC_END_SESSION_URL: str = getattr(
    settings,
    "KC_UTILS_OIDC_END_SESSION_URL",
    "",
)
if not KC_UTILS_OIDC_END_SESSION_URL:
    KC_UTILS_OIDC_END_SESSION_URL = (
        f"https://{KC_UTILS_KC_HOST}/auth/realms/"
        f"{KC_UTILS_KC_REALM}/protocol/openid-connect/logout"
    )

KC_UTILS_OIDC_TOKEN_URL: str = getattr(settings, "KC_UTILS_OIDC_TOKEN_URL", "")
if not KC_UTILS_OIDC_TOKEN_URL:
    KC_UTILS_OIDC_TOKEN_URL = (
        f"https://{KC_UTILS_KC_HOST}/auth/realms/"
        f"{KC_UTILS_KC_REALM}/protocol/openid-connect/token"
    )

# Redirect field query parameter name
KC_UTILS_OIDC_REDIRECT_OK_FIELD_NAME: str = getattr(
    settings,
    "KC_UTILS_OIDC_REDIRECT_OK_FIELD_NAME",
    "next",
)
KC_UTILS_OIDC_REDIRECT_ERROR_FIELD_NAME: str = getattr(
    settings,
    "KC_UTILS_OIDC_REDIRECT_ERROR_FIELD_NAME",
    "error",
)
# Hosts, besides the request's own host, that the redirect fields above may point
# at, e.g. a frontend served from another domain than the API.
KC_UTILS_ALLOWED_REDIRECT_HOSTS: list[str] = getattr(
    settings,
    "KC_UTILS_ALLOWED_REDIRECT_HOSTS",
    [],
)

# OIDC Client id and Secret
KC_UTILS_OIDC_RP_CLIENT_ID: str = getattr(settings, "KC_UTILS_OIDC_RP_CLIENT_ID", "")
KC_UTILS_OIDC_RP_CLIENT_SECRET: str = getattr(
    settings,
    "KC_UTILS_OIDC_RP_CLIENT_SECRET",
    "",
)

KC_UTILS_OIDC_RP_SCOPES: list[str] = getattr(
    settings,
    "KC_UTILS_OIDC_RP_SCOPES",
    ["openid", "email", "profile", "offline_access"],
)
KC_UTILS_OIDC_USE_PKCE: bool = getattr(settings, "KC_UTILS_OIDC_USE_PKCE", True)
KC_UTILS_OIDC_RANDOM_SIZE: int = getattr(settings, "KC_UTILS_OIDC_RANDOM_SIZE", 32)

# OIDC url name
KC_UTILS_OIDC_CALLBACK_URL_NAME: str = getattr(
    settings,
    "KC_UTILS_OIDC_CALLBACK_URL_NAME",
    "oidc_callback",
)
KC_UTILS_OIDC_AUTHENTICATE_URL_NAME: str = getattr(
    settings,
    "KC_UTILS_OIDC_AUTHENTICATE_URL_NAME",
    "oidc_authentication",
)
KC_UTILS_OIDC_LOGOUT_URL_NAME: str = getattr(
    settings,
    "KC_UTILS_OIDC_LOGOUT_URL_NAME",
    "oidc_logout",
)

KC_UTILS_SESSION_ENGINE: str = getattr(settings, "SESSION_ENGINE", "")
KC_UTILS_USER_SUPERADMIN_ROLE: str = getattr(
    settings,
    "KC_UTILS_USER_SUPERADMIN_ROLE",
    "super_admin",
)

KC_UTILS_KC_SERVER_URL: str = getattr(
    settings,
    "KC_UTILS_KC_SERVER_URL",
    "",
)

KC_UTILS_KC_ADMIN_USER: str = getattr(settings, "KC_UTILS_KC_ADMIN_USER", "")
KC_UTILS_KC_ADMIN_PASSWORD: str = getattr(settings, "KC_UTILS_KC_ADMIN_PASSWORD", "")

KC_UTILS_KC_ADMIN_REALM: str = getattr(settings, "KC_UTILS_KC_ADMIN_REALM", "master")
KC_UTILS_KC_ADMIN_ID: str = getattr(settings, "KC_UTILS_KC_ADMIN_ID", "admin-cli")

KC_UTILS_KC_CLIENT_ID: str = getattr(settings, "KC_UTILS_KC_CLIENT_ID", "core")
KC_UTILS_KC_CLIENT_SECRET: str = getattr(settings, "KC_UTILS_KC_CLIENT_SECRET", "")
KC_UTILS_KC_FRONTEND_CLIENT_ID: str = getattr(
    settings,
    "KC_UTILS_KC_FRONTEND_CLIENT_ID",
    "frontend",
)

KC_UTILS_CREATE_QUEUES: dict = getattr(settings, "KC_UTILS_CREATE_QUEUES", {})
KC_UTILS_CONSUMER_QUEUES: dict = getattr(settings, "KC_UTILS_CONSUMER_QUEUES", {})
RABBITMQ_URL: str = getattr(settings, "RABBITMQ_URL", "")

KC_UTILS_MESSAGE_MAX_RETRIES: int = getattr(
    settings,
    "KC_UTILS_MESSAGE_MAX_RETRIES",
    10,
)

KC_UTILS_TENANT_SCHEMA: str = getattr(settings, "KC_UTILS_TENANT_SCHEMA", "public")

KC_UTILS_PREDEFINED_ROLES_PROVIDER: str = getattr(
    settings,
    "KC_UTILS_PREDEFINED_ROLES_PROVIDER",
    "",
)

# "app_label.ModelName" of the project's fingerprint model (see
# keycloak_utils.rbac.django). With it, KeycloakPredefinedRole upgrades a predefined
# group it wrote and detaches one that was edited; without it, an existing group is
# left as it is.
KC_UTILS_SEEDED_ROLE_MODEL: str = getattr(settings, "KC_UTILS_SEEDED_ROLE_MODEL", "")

# False: the sync routines write no Authorization Services object -- no resource,
# scope, permission or policy, no resource-server setting, and new private clients are
# created with authorization off. Role sync then pushes names only, and
# -migrate-permissions does nothing. For a project whose roles are composed in Django,
# where Keycloak carries identity and role names alone.
KC_UTILS_SYNC_AUTHORIZATION: bool = getattr(
    settings, "KC_UTILS_SYNC_AUTHORIZATION", True
)

# Dotted paths of a project's own sync classes the Celery sync task may run, on top of
# the library's routines. The task imports nothing that is not on this list or the
# library's.
KC_UTILS_SYNC_ALLOWED_CLASSES = getattr(settings, "KC_UTILS_SYNC_ALLOWED_CLASSES", [])
if isinstance(KC_UTILS_SYNC_ALLOWED_CLASSES, str):
    KC_UTILS_SYNC_ALLOWED_CLASSES = [KC_UTILS_SYNC_ALLOWED_CLASSES]

KC_UTILS_PERMISSIONS_PAGINATION_CLASS: type | None = getattr(
    settings,
    "KC_UTILS_PERMISSIONS_PAGINATION_CLASS",
    None,
)

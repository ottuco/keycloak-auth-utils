import logging

from django.core.management.base import BaseCommand
from keycloak import KeycloakAdmin

from ...conf import (
    KC_UTILS_KC_ADMIN_ID,
    KC_UTILS_KC_ADMIN_PASSWORD,
    KC_UTILS_KC_ADMIN_REALM,
    KC_UTILS_KC_ADMIN_USER,
    KC_UTILS_KC_CLIENT_ID,
    KC_UTILS_KC_SERVER_URL,
)

logger = logging.getLogger(__name__)


def get_client_uuid(admin, client_id):
    for c in admin.get_clients():
        if c.get("clientId") == client_id:
            return c["id"]
    return None


def get_realm_entities(admin, client_uuid):
    return {
        "scopes": sorted(
            [s["name"] for s in admin.get_client_authz_scopes(client_uuid)],
        ),
        "resources": sorted(
            [r["name"] for r in admin.get_client_authz_resources(client_uuid)],
        ),
        "permissions": sorted(
            [p["name"] for p in admin.get_client_authz_permissions(client_uuid)],
        ),
        "policies": sorted(
            [p["name"] for p in admin.get_client_authz_policies(client_uuid)],
        ),
        "roles": sorted(
            [r["name"] for r in admin.get_client_roles(client_uuid)],
        ),
        "users": sorted(
            [u["username"] for u in admin.get_users()],
        ),
    }


class Command(BaseCommand):
    help = "Compare two Keycloak realms' authz entities (scopes, permissions, roles, policies, resources, users)"

    def add_arguments(self, parser):
        parser.add_argument("realm_a", type=str, help="First realm name")
        parser.add_argument("realm_b", type=str, help="Second realm name")
        parser.add_argument(
            "--client-id",
            type=str,
            default=KC_UTILS_KC_CLIENT_ID,
            help="Client ID to compare (default: KC_UTILS_KC_CLIENT_ID)",
        )
        parser.add_argument(
            "--server-url",
            type=str,
            default=KC_UTILS_KC_SERVER_URL,
        )
        parser.add_argument(
            "--admin-username",
            type=str,
            default=KC_UTILS_KC_ADMIN_USER,
        )
        parser.add_argument(
            "--admin-secret",
            type=str,
            default=KC_UTILS_KC_ADMIN_PASSWORD,
        )
        parser.add_argument(
            "--admin-realm",
            type=str,
            default=KC_UTILS_KC_ADMIN_REALM,
        )
        parser.add_argument(
            "--admin-id",
            type=str,
            default=KC_UTILS_KC_ADMIN_ID,
        )

    def _connect(self, realm_name, options):
        return KeycloakAdmin(
            server_url=options["server_url"],
            username=options["admin_username"],
            password=options["admin_secret"],
            realm_name=realm_name,
            user_realm_name=options["admin_realm"],
            client_id=options["admin_id"],
        )

    def _diff(self, name, list_a, list_b, realm_a, realm_b):
        set_a, set_b = set(list_a), set(list_b)
        only_a = sorted(set_a - set_b)
        only_b = sorted(set_b - set_a)
        common = len(set_a & set_b)

        self.stdout.write("")
        self.stdout.write("=" * 60)
        self.stdout.write(
            f"  {name}: {len(list_a)} in {realm_a}, {len(list_b)} in {realm_b}, {common} in common",
        )
        self.stdout.write("=" * 60)

        if only_a:
            self.stdout.write(
                self.style.WARNING(f"  Only in {realm_a} ({len(only_a)}):"),
            )
            for item in only_a[:20]:
                self.stdout.write(f"    - {item}")
            if len(only_a) > 20:
                self.stdout.write(f"    ... and {len(only_a) - 20} more")

        if only_b:
            self.stdout.write(
                self.style.WARNING(f"  Only in {realm_b} ({len(only_b)}):"),
            )
            for item in only_b[:20]:
                self.stdout.write(f"    + {item}")
            if len(only_b) > 20:
                self.stdout.write(f"    ... and {len(only_b) - 20} more")

        if not only_a and not only_b:
            self.stdout.write(self.style.SUCCESS("  MATCH"))

    def handle(self, *args, **options):
        realm_a = options["realm_a"]
        realm_b = options["realm_b"]
        client_id = options["client_id"]

        self.stdout.write(f"Comparing {realm_a} vs {realm_b} (client: {client_id})")

        admin_a = self._connect(realm_a, options)
        client_uuid_a = get_client_uuid(admin_a, client_id)
        if not client_uuid_a:
            self.stderr.write(
                self.style.ERROR(f"Client '{client_id}' not found in {realm_a}"),
            )
            return

        admin_b = self._connect(realm_b, options)
        client_uuid_b = get_client_uuid(admin_b, client_id)
        if not client_uuid_b:
            self.stderr.write(
                self.style.ERROR(f"Client '{client_id}' not found in {realm_b}"),
            )
            return

        self.stdout.write(f"Fetching entities from {realm_a}...")
        entities_a = get_realm_entities(admin_a, client_uuid_a)
        self.stdout.write(f"Fetching entities from {realm_b}...")
        entities_b = get_realm_entities(admin_b, client_uuid_b)

        for entity_type in entities_a:
            self._diff(
                entity_type.upper(),
                entities_a[entity_type],
                entities_b[entity_type],
                realm_a,
                realm_b,
            )

        self.stdout.write("")

import importlib
from io import StringIO
from unittest import mock

import pytest
from django.core.management import call_command

COMMAND = "keycloak_utils.contrib.django.management.commands.compare_realms"


def make_admin(client_id="frontend", scopes=(), roles=(), users=()):
    admin = mock.Mock()
    admin.get_clients.return_value = [
        {"clientId": "other", "id": "uuid-other"},
        {"clientId": client_id, "id": "uuid-" + client_id},
    ]
    admin.get_client_authz_scopes.return_value = [{"name": n} for n in scopes]
    admin.get_client_authz_resources.return_value = []
    admin.get_client_authz_permissions.return_value = []
    admin.get_client_authz_policies.return_value = []
    admin.get_client_roles.return_value = [{"name": n} for n in roles]
    admin.get_users.return_value = [{"username": n} for n in users]
    return admin


def run(admins, *args):
    out, err = StringIO(), StringIO()
    with mock.patch(f"{COMMAND}.KeycloakAdmin", side_effect=admins):
        command = importlib.import_module(COMMAND).Command()
        call_command(command, *args, stdout=out, stderr=err)
    return out.getvalue(), err.getvalue()


def test_lists_what_is_only_in_one_realm():
    a = make_admin(scopes=["view", "edit"], roles=["admin"], users=["sara"])
    b = make_admin(scopes=["view"], roles=["admin"], users=["sara", "omar"])

    out, _ = run([a, b], "realm-a", "realm-b", "--client-id", "frontend")

    assert "SCOPES: 2 in realm-a, 1 in realm-b, 1 in common" in out
    assert "Only in realm-a (1):" in out
    assert "    - edit" in out
    assert "USERS: 1 in realm-a, 2 in realm-b, 1 in common" in out
    assert "    + omar" in out
    assert "MATCH" in out  # roles are the same


def test_long_differences_are_cut_at_twenty():
    a = make_admin(users=[f"user{i:02}" for i in range(25)])
    b = make_admin()

    out, _ = run([a, b], "realm-a", "realm-b", "--client-id", "frontend")

    assert "Only in realm-a (25):" in out
    assert "... and 5 more" in out


@pytest.mark.parametrize("missing_in", ["realm-a", "realm-b"])
def test_missing_client_stops_with_an_error(missing_in):
    a = make_admin(client_id="frontend" if missing_in != "realm-a" else "x")
    b = make_admin(client_id="frontend" if missing_in != "realm-b" else "x")

    out, err = run([a, b], "realm-a", "realm-b", "--client-id", "frontend")

    assert f"Client 'frontend' not found in {missing_in}" in err
    assert "SCOPES" not in out


def test_only_reads_from_keycloak():
    a, b = make_admin(), make_admin()

    run([a, b], "realm-a", "realm-b", "--client-id", "frontend")

    for admin in (a, b):
        called = {name for name, *_ in admin.method_calls}
        assert called and all(name.startswith("get_") for name in called)

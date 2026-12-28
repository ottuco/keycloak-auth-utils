"""The async sync task: a class allowlist, no admin password in its args (#161495)."""

import inspect
import json
from unittest import mock

import celery
import pytest
from django.contrib.auth.models import Group, Permission
from django.core.management import call_command

from keycloak_utils.contrib.django import conf as kc_conf
from keycloak_utils.contrib.django.management.commands.sync_keycloak import Command
from keycloak_utils.sync import tasks
from keycloak_utils.sync.django import core, mixins

pytestmark = pytest.mark.django_db

TASK_NAME = "keycloak_utils.sync.run_sync_routine_by_class_name"
_command_module = "keycloak_utils.contrib.django.management.commands.sync_keycloak"

WORKER_SETTINGS = {
    "KC_UTILS_KC_SERVER_URL": "https://kc.settings.example",
    "KC_UTILS_KC_ADMIN_USER": "settings-admin",
    "KC_UTILS_KC_ADMIN_PASSWORD": "settings-password",
    "KC_UTILS_KC_ADMIN_REALM": "master",
    "KC_UTILS_KC_ADMIN_ID": "admin-cli",
}
LEGACY_CONFIG = {
    "server_url": "https://kc.caller.example",
    "username": "caller-admin",
    "password": "caller-password",
    "client_id": "caller-cli",
    "user_realm_name": "caller-master",
    "realm_name": "tenant-a",
}


class ProjectSyncRoutine:
    """A project's own routine, allowed only through KC_UTILS_SYNC_ALLOWED_CLASSES."""

    ran_with = []

    def __init__(self, *args):
        self.args = args

    def run_routine(self):
        ProjectSyncRoutine.ran_with.append(self.args)


PROJECT_CLASSPATH = f"{__name__}.ProjectSyncRoutine"


@pytest.fixture
def worker_settings():
    with mock.patch.multiple(kc_conf, **WORKER_SETTINGS):
        yield


@pytest.fixture
def initialize():
    with mock.patch.object(tasks.kc_admin, "initialize") as init:
        yield init


# ===================================================================
# 1. Allowlist
# ===================================================================


class TestAllowlist:
    @pytest.mark.parametrize(
        "classpath",
        [
            "os.system",
            "subprocess.Popen",
            "tests.test_rest_framework.never_imported.Evil",
            # Inside the library but not a sync routine.
            "keycloak_utils.sync.kc_admin.KeycloakAdminSingleton",
            "keycloak_utils.sync.django.core.Group",
            PROJECT_CLASSPATH,  # not listed in the setting
        ],
    )
    def test_refuses_classpath_outside_allowlist_without_import(
        self, classpath, initialize
    ):
        with (
            mock.patch.object(tasks, "import_module") as import_module,
            mock.patch.object(tasks, "logger") as logger,
            pytest.raises(tasks.SyncClassNotAllowed),
        ):
            tasks.run_sync_routine_by_class_name(classpath, realm_name="tenant-a")

        import_module.assert_not_called()
        initialize.assert_not_called()
        logger.error.assert_called_once()
        assert classpath in logger.error.call_args[0]

    def test_refuses_classpath_in_legacy_call_too(self, initialize):
        with (
            mock.patch.object(tasks, "import_module") as import_module,
            pytest.raises(tasks.SyncClassNotAllowed),
        ):
            tasks.run_sync_routine_by_class_name(LEGACY_CONFIG, "os.system", "ls")

        import_module.assert_not_called()
        initialize.assert_not_called()

    @pytest.mark.parametrize(
        "routine",
        list(Command.sync_routines),
    )
    def test_every_routine_the_command_sends_still_runs(
        self, routine, initialize, worker_settings
    ):
        classpath = Command.sync_routines[routine]["classpath"]
        with mock.patch(classpath) as sync_class:
            assert tasks.run_sync_routine_by_class_name(
                classpath, "arg-1", realm_name="tenant-a"
            )

        sync_class.assert_called_once_with("arg-1")
        sync_class.return_value.run_routine.assert_called_once_with()

    def test_every_library_sync_base_subclass_is_allowed(self):
        subclasses = {
            f"{cls.__module__}.{cls.__qualname__}"
            for _, cls in inspect.getmembers(core, inspect.isclass)
            if issubclass(cls, core.KeycloakSync)
            and cls is not core.KeycloakSync
            and cls.__module__ == core.__name__
        }

        assert subclasses <= tasks.LIBRARY_SYNC_CLASSES

    def test_class_listed_in_setting_runs(self, initialize, worker_settings):
        ProjectSyncRoutine.ran_with.clear()
        with mock.patch.object(
            kc_conf, "KC_UTILS_SYNC_ALLOWED_CLASSES", [PROJECT_CLASSPATH]
        ):
            assert tasks.run_sync_routine_by_class_name(
                PROJECT_CLASSPATH, "x", realm_name="tenant-a"
            )

        assert ProjectSyncRoutine.ran_with == [("x",)]


# ===================================================================
# 2. Credentials come from the worker's settings
# ===================================================================


class TestWorkerCredentials:
    classpath = "keycloak_utils.sync.django.core.KeycloakRole"

    def test_worker_signs_in_with_settings(self, initialize, worker_settings):
        with mock.patch(self.classpath):
            tasks.run_sync_routine_by_class_name(self.classpath, realm_name="tenant-a")

        initialize.assert_called_once_with(
            server_url="https://kc.settings.example",
            username="settings-admin",
            password="settings-password",
            client_id="admin-cli",
            user_realm_name="master",
            realm_name="tenant-a",
        )

    def test_legacy_kc_admin_config_is_accepted_and_its_password_ignored(
        self, initialize, worker_settings
    ):
        with (
            mock.patch(self.classpath) as sync_class,
            mock.patch.object(tasks, "logger") as logger,
        ):
            assert tasks.run_sync_routine_by_class_name(
                LEGACY_CONFIG, self.classpath, "arg-1"
            )

        sync_class.assert_called_once_with("arg-1")
        initialize.assert_called_once_with(
            server_url="https://kc.settings.example",
            username="settings-admin",
            password="settings-password",
            client_id="admin-cli",
            user_realm_name="master",
            realm_name="tenant-a",
        )
        logger.warning.assert_called_once()
        message = logger.warning.call_args[0][0]
        assert "kc_admin_config" in message
        assert "password" in message and "ignored" in message
        assert "caller-password" not in repr(logger.mock_calls)


# ===================================================================
# 3. The command
# ===================================================================


def _run_command(*argv):
    call_command(Command(), *argv)


class TestCommandAsync:
    def test_async_mode_sends_no_password(self):
        with (
            mock.patch(f"{_command_module}.kc_admin") as kc_admin,
            mock.patch(f"{_command_module}.logger") as logger,
            mock.patch.object(celery, "current_app") as app,
        ):
            _run_command(
                "-migrate-groups",
                "-migrate-users",
                "-delegate-celery",
                "--server-url",
                "https://kc.cli.example",
                "--admin-username",
                "cli-admin",
                "--admin-secret",
                "cli-password",
                "--realm-name",
                "tenant-a",
            )

        kc_admin.initialize.assert_called_once()  # the command's own connection check
        # The CLI credentials cannot reach the worker: the command says so.
        assert "do not reach it" in logger.warning.call_args[0][0]
        assert app.send_task.call_count == 2
        for call in app.send_task.call_args_list:
            assert call.args == (TASK_NAME,)
            sent = repr(call.kwargs)
            assert "cli-password" not in sent
            assert "password" not in sent
            assert "cli-admin" not in sent
            assert call.kwargs["kwargs"] == {"realm_name": "tenant-a"}
        assert [c.kwargs["args"] for c in app.send_task.call_args_list] == [
            ("keycloak_utils.sync.django.core.KeycloakRole",),
            ("keycloak_utils.sync.django.core.KeycloakUser",),
        ]

    def test_sync_mode_unchanged(self):
        classpath = "keycloak_utils.sync.django.core.KeycloakRole"
        with (
            mock.patch(f"{_command_module}.kc_admin") as kc_admin,
            mock.patch.object(celery, "current_app") as app,
            mock.patch(classpath) as sync_class,
        ):
            _run_command(
                "-migrate-groups",
                "--server-url",
                "https://kc.cli.example",
                "--admin-username",
                "cli-admin",
                "--admin-secret",
                "cli-password",
                "--realm-name",
                "tenant-a",
            )

        app.send_task.assert_not_called()
        expected = mock.call(
            server_url="https://kc.cli.example",
            username="cli-admin",
            password="cli-password",
            client_id=kc_conf.KC_UTILS_KC_ADMIN_ID,
            user_realm_name=kc_conf.KC_UTILS_KC_ADMIN_REALM,
        )
        assert kc_admin.initialize.call_args_list == [expected, expected]
        assert kc_admin.connection.realm_name == "tenant-a"
        sync_class.assert_called_once_with()
        sync_class.return_value.run_routine.assert_called_once_with()


# ===================================================================
# 4. Before/after: the same realm, the same sync result
# ===================================================================


class _Response:
    def __init__(self, status_code, data=None):
        self.status_code = status_code
        self._data = data
        self.text = ""

    def json(self):
        return self._data


class FixtureRealm:
    """A Keycloak realm in memory: a frontend client whose mapper another service fills."""

    def __init__(self):
        self.writes = []
        self.connection = mock.MagicMock()
        self.connection.realm_name = None
        self.connection.raw_get.side_effect = self._get
        self.connection.raw_put.side_effect = self._put
        self.connection.raw_post.side_effect = self._put
        self.connection.raw_delete.side_effect = self._put

    def initialize(self, realm_name=None, **credentials):
        self.connection.realm_name = realm_name

    def get_clients(self):
        assert self.connection.realm_name == "fixture-realm"
        return [{"clientId": "frontend", "id": "frontend-uuid"}]

    def _get(self, url):
        return _Response(
            200,
            [
                {
                    "id": "mapper-uuid",
                    "name": "role-permissions-mapper",
                    "config": {"claim.value": json.dumps({"other": {"r": ["p"]}})},
                }
            ],
        )

    def _put(self, url, data=None):
        self.writes.append((url, json.loads(data) if data else None))
        return _Response(204)


def _sync_result(run):
    realm = FixtureRealm()
    mixins._frontend_uuid_cache.clear()
    with (
        mock.patch.object(mixins, "kc_admin", realm),
        mock.patch.object(tasks, "kc_admin", realm),
        mock.patch(f"{_command_module}.kc_admin", realm),
        mock.patch.multiple(kc_conf, **WORKER_SETTINGS),
    ):
        run()
    return realm.writes


class TestSyncResultBeforeAfter:
    classpath = "keycloak_utils.sync.django.core.KeycloakRolePermsMapper"

    @pytest.fixture(autouse=True)
    def realm_groups(self):
        group = Group.objects.create(name="cashier")
        group.permissions.add(*Permission.objects.filter(codename__startswith="view_"))

    def test_sync_result_identical(self):
        sync_mode = _sync_result(
            lambda: _run_command(
                "-migrate-role-perms-mapper",
                "--server-url",
                "https://kc.settings.example",
                "--realm-name",
                "fixture-realm",
            )
        )
        legacy_task = _sync_result(
            lambda: tasks.run_sync_routine_by_class_name(
                dict(LEGACY_CONFIG, realm_name="fixture-realm"), self.classpath
            )
        )
        new_task = _sync_result(
            lambda: tasks.run_sync_routine_by_class_name(
                self.classpath, realm_name="fixture-realm"
            )
        )

        assert sync_mode  # the routine wrote the mapper
        url, payload = sync_mode[0]
        assert url.startswith("/auth/admin/realms/fixture-realm/")
        assert set(json.loads(payload["config"]["claim.value"])) == {"other", "core"}
        assert legacy_task == sync_mode
        assert new_task == sync_mode

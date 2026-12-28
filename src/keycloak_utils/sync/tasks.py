import logging
from importlib import import_module

from celery import shared_task

from keycloak_utils.contrib.django import conf as kc_conf
from keycloak_utils.sync.kc_admin import kc_admin

logger = logging.getLogger(__name__)

# The library's sync routines: every KeycloakSync subclass in sync.django.core, plus
# KeycloakRolePermsMapper, which stands alone by design. A project's own classes go
# in KC_UTILS_SYNC_ALLOWED_CLASSES.
LIBRARY_SYNC_CLASSES = frozenset(
    f"keycloak_utils.sync.django.core.{name}"
    for name in (
        "KeycloakBase",
        "KeycloakPermission",
        "KeycloakRole",
        "KeycloakRoleName",
        "KeycloakRolePermsMapper",
        "KeycloakPredefinedRole",
        "KeycloakPredefinedRoleAdoption",
        "KeycloakUser",
    )
)


class SyncClassNotAllowed(ValueError):
    """The task was asked to run a class that is not on the sync allowlist."""


def _check_allowed(classpath):
    if classpath in LIBRARY_SYNC_CLASSES:
        return
    if classpath in kc_conf.KC_UTILS_SYNC_ALLOWED_CLASSES:
        return
    logger.error(
        "Refused to run sync class %r: it is not a library sync routine and not in "
        "KC_UTILS_SYNC_ALLOWED_CLASSES.",
        classpath,
    )
    raise SyncClassNotAllowed(
        f"{classpath!r} is not an allowed sync class; list it in "
        "KC_UTILS_SYNC_ALLOWED_CLASSES to run it."
    )


@shared_task(name="keycloak_utils.sync.run_sync_routine_by_class_name")
def run_sync_routine_by_class_name(*args, realm_name=None, **kwargs):
    """
    Celery task to run Keycloak synchronization routines.

    Called as ``(classpath, *extra_args)`` with ``realm_name`` as a keyword. The worker
    signs in to Keycloak with its own settings (KC_UTILS_KC_SERVER_URL and
    KC_UTILS_KC_ADMIN_*): no credential travels in the task arguments.

    Deprecated, accepted for one release: ``(kc_admin_config, classpath, *extra_args)``
    as sent by older callers. Only its ``realm_name`` is used; the password and the
    rest of the connection settings in it are ignored.

    Args:
        classpath (str): Full import path to the sync class (e.g.,
            'keycloak_utils.sync.django.core.KeycloakBase'). It must be a library
            sync routine or listed in KC_UTILS_SYNC_ALLOWED_CLASSES.
        realm_name (str): Target realm name.

    Returns:
        bool: True if synchronization completes successfully

    Raises:
        SyncClassNotAllowed: If the classpath is not on the allowlist; nothing is
            imported then.
        Exception: Any other exceptions that occur during sync routine execution
    """
    if args and isinstance(args[0], dict):
        kc_admin_config, *args = args
        logger.warning(
            "The kc_admin_config task argument is deprecated: its password is "
            "ignored, and the worker signs in with KC_UTILS_KC_ADMIN_* settings. "
            "Only its realm_name is used."
        )
        realm_name = kc_admin_config.get("realm_name", realm_name)

    classpath, *args = args
    _check_allowed(classpath)

    try:
        kc_admin.initialize(
            server_url=kc_conf.KC_UTILS_KC_SERVER_URL,
            username=kc_conf.KC_UTILS_KC_ADMIN_USER,
            password=kc_conf.KC_UTILS_KC_ADMIN_PASSWORD,
            client_id=kc_conf.KC_UTILS_KC_ADMIN_ID,
            user_realm_name=kc_conf.KC_UTILS_KC_ADMIN_REALM,
            realm_name=realm_name,
        )

        # Dynamic import using classpath
        module_path, class_name = classpath.rsplit(".", 1)
        module = import_module(module_path)
        sync_class = getattr(module, class_name)

        # Initialize and run the sync routine
        sync_instance = sync_class(*args)
        sync_instance.run_routine()

        return True
    except Exception as e:
        logger.error(f"Error running sync routine for {classpath}: {str(e)}")
        raise

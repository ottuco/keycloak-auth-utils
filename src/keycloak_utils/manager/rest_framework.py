import typing

from django.core.cache import cache

from .base import BasePublicKeyManager


class DjangoKeyManager(BasePublicKeyManager):
    cache_key_prefix = "keycloak_public_key"

    @property
    def cache_key(self) -> str:
        return f"{self.cache_key_prefix}_{self.realm}"

    @property
    def ttl(self) -> int:  # type: ignore[override]
        from ..contrib.django import conf

        return conf.KC_UTILS_KC_PUBLIC_KEY_TTL

    def get_timeout(self) -> tuple[float, float]:
        from ..contrib.django import conf

        return conf.KC_UTILS_KC_CONNECT_TIMEOUT, conf.KC_UTILS_KC_READ_TIMEOUT

    def get_refresh_interval(self) -> float:
        from ..contrib.django import conf

        return conf.KC_UTILS_KC_KEY_REFRESH_INTERVAL

    def claim_refresh(self) -> bool:
        # In the Django cache, so the limit holds across the workers sharing it.
        interval = self.get_refresh_interval()
        if interval <= 0:
            return True
        return cache.add(f"{self.cache_key}_refresh", 1, timeout=interval)

    def set_key(self, key: str, *args, **kwargs) -> str:
        cache.set(self.cache_key, key, timeout=self.ttl)
        return key

    def refresh_key(self, *args, **kwargs) -> str:
        # cache.set replaces the key in one step, so no worker sees it missing.
        return self.set_key(self.get_fresh_pem_key(), *args, **kwargs)

    def clear_cache(self, *args, **kwargs):
        cache.delete(self.cache_key)

    def get_key_from_cache(self, *args, **kwargs) -> typing.Optional[str]:
        return cache.get(self.cache_key)

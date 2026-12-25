from asgiref.sync import sync_to_async

from ..errors import JWTSignatureError
from ..manager.fastapi import AsyncFastAPIKeyManager, FastAPIKeyManager
from ..utils import verify_token
from .base import BaseTokenVerifier, IssuerSetting, expected_issuers, log_key_refresh


class AsyncFastAPITokenVerifier:
    """Async token verifier for FastAPI."""

    def __init__(
        self,
        access_token: str,
        host: str,
        realm: str,
        algorithms: list[str],
        audience: str,
        issuer: IssuerSetting = None,
    ):
        self.access_token = access_token
        self.host = host
        self.realm = realm
        self.algorithms = algorithms
        self.audience = audience
        self.issuer = issuer
        self.manager = AsyncFastAPIKeyManager(host=host, realm=realm)

    async def get_claims(self, force: bool = False) -> dict:
        """Verify the token asynchronously using the public key.

        On a signature that does not match the cached key the key is fetched
        once more and the token checked again, at most once per realm in the
        manager's refresh interval.
        """

        try:
            return await self.verify_with_key(force=force)
        except JWTSignatureError:
            if force or not self.manager.claim_refresh():
                raise
            log_key_refresh(self.realm)
            return await self.verify_with_key(force=True)

    async def verify_with_key(self, force: bool = False) -> dict:
        public_key = await self.manager.get_key(force=force)
        return await sync_to_async(verify_token)(
            access_token=self.access_token,
            public_key=public_key,
            algorithms=self.algorithms,
            audience=self.audience,
            issuer=expected_issuers(
                self.issuer,
                realm=self.realm,
                host=self.host,
            ),
        )


class FastAPITokenVerifier(BaseTokenVerifier):
    """Synchronous verifier retained for backwards compatibility."""

    manager = FastAPIKeyManager

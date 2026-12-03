import logging
from collections.abc import Callable, Iterator
from contextlib import contextmanager

from aiohttp import ClientError, ClientResponseError
from aiohttp.web import HTTPBadGateway
from neuro_admin_client import Action, AdminClient
from neuro_admin_client import Permission as AdminPermission
from neuro_auth_client import AuthClient, Permission
from yarl import URL

from platform_buckets_api.storage import BaseBucket

logger = logging.getLogger(__name__)


@contextmanager
def _handle_admin_errors() -> Iterator[None]:
    try:
        yield
    except (ClientError, TimeoutError, ValueError, TypeError, KeyError) as exc:
        status = exc.status if isinstance(exc, ClientResponseError) else None
        logger.warning(
            "Admin permission request failed (%s, HTTP status %s).",
            type(exc).__name__,
            status,
        )
        raise HTTPBadGateway() from None


def _blob_path(uri: URL) -> tuple[str, ...]:
    if uri.host is None:
        if uri.path:
            raise ValueError("A blob URI with a path requires a host.")
        return ()
    return (uri.host, *(part for part in uri.path.split("/") if part))


class _BlobGrants:
    def __init__(self, permissions: list[AdminPermission]) -> None:
        self._actions: dict[tuple[str, ...], Action] = {}
        for permission in permissions:
            if permission.uri.scheme == "blob":
                if permission.uri.query_string or permission.uri.fragment:
                    raise ValueError("A blob grant must omit queries and fragments.")
                path = _blob_path(permission.uri)
                self._actions[path] = max(
                    self._actions.get(path, Action.DENY), permission.action
                )

    def allows(self, permission: Permission) -> bool:
        if "?" in permission.uri or "#" in permission.uri:
            return False
        path = _blob_path(URL(permission.uri))
        action = Action(permission.action)
        return any(
            self._actions.get(path[:length], Action.DENY) >= action
            for length in range(len(path) + 1)
        )


class PermissionsService:
    def __init__(
        self,
        auth_client: AuthClient,
        cluster_name: str,
        *,
        admin_client: AdminClient | None = None,
    ) -> None:
        self._auth_client = auth_client
        self._admin_client = admin_client
        self._bucket_cluster_uri = f"blob://{cluster_name}"

    async def get_missing_permissions(
        self, owner: str, permissions: list[Permission]
    ) -> list[Permission]:
        if self._admin_client is None:
            return list(
                await self._auth_client.get_missing_permissions(owner, permissions)
            )

        with _handle_admin_errors():
            if any("?" in perm.uri or "#" in perm.uri for perm in permissions):
                raise ValueError("Permission URIs must omit queries and fragments.")
            requested = [AdminPermission(perm.uri, perm.action) for perm in permissions]
            missing = set(
                await self._admin_client.get_missing_user_permissions(owner, requested)
            )
        return [
            perm
            for perm, typed_perm in zip(permissions, requested, strict=True)
            if typed_perm in missing
        ]

    def get_create_bucket_perms(
        self, project_name: str, org_name: str
    ) -> list[Permission]:
        return [
            Permission(f"{self._bucket_cluster_uri}/{org_name}/{project_name}", "write")
        ]

    def _get_bucket_uris(self, bucket: BaseBucket) -> list[str]:
        base = f"{self._bucket_cluster_uri}/{bucket.org_name}"
        return [
            f"{base}/{bucket.project_name}/{bucket.name}",
            f"{base}/{bucket.project_name}/{bucket.id}",
        ]

    def get_bucket_read_perms(self, bucket: BaseBucket) -> list[Permission]:
        return [Permission(uri, "read") for uri in self._get_bucket_uris(bucket)]

    def get_bucket_write_perms(self, bucket: BaseBucket) -> list[Permission]:
        return [Permission(uri, "write") for uri in self._get_bucket_uris(bucket)]

    class Checker:
        def __init__(
            self, service: "PermissionsService", allows: Callable[[Permission], bool]
        ) -> None:
            self._allows = allows
            self._service = service

        def can_read(self, bucket: BaseBucket) -> bool:
            return any(
                self._allows(perm)
                for perm in self._service.get_bucket_read_perms(bucket)
            )

        def can_write(self, bucket: BaseBucket) -> bool:
            return any(
                self._allows(perm)
                for perm in self._service.get_bucket_write_perms(bucket)
            )

    async def get_perms_checker(self, owner: str) -> "PermissionsService.Checker":
        if self._admin_client is not None:
            with _handle_admin_errors():
                permissions = await self._admin_client.get_user_permissions(owner)
                return self.Checker(self, _BlobGrants(permissions).allows)

        tree = await self._auth_client.get_permissions_tree(
            owner,
            resource=self._bucket_cluster_uri,
        )
        return self.Checker(self, tree.allows)

import json
from collections.abc import AsyncIterator
from unittest.mock import AsyncMock

import pytest
from aiohttp import ClientSession, web
from aiohttp.test_utils import TestServer
from apolo_kube_client import KubeConfig
from jose import jwt
from marshmallow import ValidationError
from yarl import URL

from platform_buckets_api.api import create_app
from platform_buckets_api.config import (
    AWSProviderConfig,
    BucketsProviderType,
    Config,
    PlatformAuthConfig,
    ServerConfig,
)
from platform_buckets_api.schema import (
    Bucket,
    ImportBucketRequest,
    PersistentBucketsCredentialsRequest,
)
from platform_buckets_api.storage import (
    InMemoryBucketsStorage,
    InMemoryCredentialsStorage,
    PersistentCredentials,
    ProviderBucket,
    ProviderRole,
    UserBucket,
)
from platform_buckets_api.utils import utc_now
from tests.mocks import MockBucketProvider

BUCKETS = "/api/v1/buckets/buckets"
CREDS = "/api/v1/buckets/persistent_credentials"
PROJECT = "blob://test-cluster/org/project"
SCOPE = {"org_name": "org", "project_name": "project"}
OTHER = {"org_name": "org", "project_name": "other"}
FIND = f"{BUCKETS}/find/by_path"
TARGET = f"{BUCKETS}/target"
IMPORT = {
    "provider": "aws",
    "provider_bucket_name": "external",
    "credentials": {"key": "value"},
}


@pytest.fixture
def headers() -> dict[str, str]:
    token = jwt.encode({"identity": "user"}, "test-signing-key", algorithm="HS256")
    return {"Authorization": f"Bearer {token}"}


@pytest.fixture
def grants() -> dict[str, str]:
    return {}


@pytest.fixture
def provider() -> MockBucketProvider:
    return MockBucketProvider()


@pytest.fixture
async def client(
    monkeypatch: pytest.MonkeyPatch,
    in_memory_buckets_storage: InMemoryBucketsStorage,
    in_memory_credentials_storage: InMemoryCredentialsStorage,
    provider: MockBucketProvider,
    grants: dict[str, str],
    headers: dict[str, str],
) -> AsyncIterator[ClientSession]:
    async def verify(request: web.Request) -> web.Response:
        assert request.headers["Authorization"] == headers["Authorization"]
        return web.json_response({"name": "user"})

    async def check(request: web.Request) -> web.Response:
        missing = [
            perm
            for perm in await request.json()
            if not any(
                (perm["uri"] == uri or perm["uri"].startswith(uri + "/"))
                and (action == "write" or action == perm["action"])
                for uri, action in grants.items()
            )
        ]
        return web.json_response(
            {"missing": missing},
            status=403 if missing else 200,
            headers={"X-Apolo-Permissions-Evaluated": "true"},
        )

    async def permissions(request: web.Request) -> web.Response:
        return web.json_response(
            {"permissions": [{"uri": k, "action": v} for k, v in grants.items()]}
        )

    upstream = web.Application()
    path = "/apis/admin/v1/users/user/permissions"
    upstream.add_routes(
        [
            web.get("/api/v1/users/user", verify),
            web.post(f"{path}/check", check),
            web.get(path, permissions),
        ]
    )
    for bucket_id, project, name in [
        ("target", "project", "shared"),
        ("sibling", "project", "private"),
        ("allowed", "other", "shared"),
    ]:
        await in_memory_buckets_storage.create_bucket(
            UserBucket(
                id=bucket_id,
                name=name,
                owner="owner",
                org_name="org",
                project_name=project,
                created_at=utc_now(),
                public=False,
                provider_bucket=ProviderBucket(BucketsProviderType.AWS, bucket_id),
            )
        )
    for owner, bucket_id in [("owner", "target"), ("user", "allowed")]:
        await in_memory_credentials_storage.create_credentials(
            PersistentCredentials(
                id=f"{owner}-id",
                name=f"{owner}-key",
                owner=owner,
                bucket_ids=[bucket_id],
                role=ProviderRole(owner, BucketsProviderType.AWS, {"token": owner}),
            )
        )
    monkeypatch.setattr(
        "platform_buckets_api.api.K8SBucketsStorage",
        lambda selector: in_memory_buckets_storage,
    )
    monkeypatch.setattr(
        "platform_buckets_api.api.K8SCredentialsStorage",
        lambda client: in_memory_credentials_storage,
    )
    async with TestServer(upstream) as server:
        config = Config(
            server=ServerConfig(),
            platform_auth=PlatformAuthConfig(server.make_url("/"), "service-token"),
            kube=KubeConfig(endpoint_url="https://kubernetes.test"),
            cluster_name="test-cluster",
            bucket_provider=AWSProviderConfig(
                s3_role_arn="unused", region_name="unused"
            ),
            admin_url=server.make_url("/apis/admin/v1"),
        )
        app = await create_app(config, _bucket_provider=provider)
        async with (
            TestServer(app) as api,
            ClientSession(base_url=api.make_url("/")) as session,
        ):
            yield session


async def test_health(client: ClientSession, headers: dict[str, str]) -> None:
    for path in ["/ping", "/api/v1/ping"]:
        async with client.get(path) as resp:
            assert resp.status == 200
            assert await resp.text() == "Pong"
    async with client.get("/api/v1/secured-ping") as resp:
        assert resp.status == 401
    async with client.get("/api/v1/secured-ping", headers=headers) as resp:
        assert resp.status == 200


READ = [
    ("GET", FIND, {"path": "org/project/shared/key"}, None),
    ("GET", TARGET, OTHER, None),
    ("GET", f"{BUCKETS}/shared", SCOPE, None),
    ("POST", f"{TARGET}/make_tmp_credentials", OTHER, None),
    ("POST", f"{TARGET}/sign_blob_url", OTHER, {"key": "file"}),
    (
        "POST",
        CREDS,
        {"bucket_id": "allowed"},
        {"bucket_ids": ["target"], "read_only": True},
    ),
]
WRITE = [
    ("POST", BUCKETS, OTHER, {**SCOPE, "name": "new"}),
    ("POST", f"{BUCKETS}/import/external", OTHER, {**SCOPE, **IMPORT, "name": "new"}),
    ("PATCH", TARGET, OTHER, {"public": True}),
    ("DELETE", TARGET, OTHER, None),
    ("POST", CREDS, {"bucket_id": "allowed"}, {"bucket_ids": ["target"]}),
]


@pytest.mark.parametrize(
    "method,path,params,body",
    READ
    + WRITE
    + [
        ("GET", BUCKETS, SCOPE, None),
        ("GET", CREDS, {}, None),
        ("GET", f"{CREDS}/owner-id", {}, None),
        ("DELETE", f"{CREDS}/owner-id", {}, None),
    ],
)
async def test_requires_token(
    client: ClientSession,
    method: str,
    path: str,
    params: dict[str, str],
    body: dict[str, object] | None,
) -> None:
    async with client.request(method, path, params=params, json=body) as resp:
        assert resp.status == 401, await resp.text()


@pytest.mark.parametrize(
    "method,path,params,body,grant",
    [
        (*case, grant)
        for grant in [
            None,
            "blob://test-cluster/org/other",
            "blob://test-cluster/another/project",
            "blob://another/org/project",
            PROJECT,
        ]
        for case in (WRITE if grant == PROJECT else READ + WRITE)
    ],
)
async def test_bucket_denied(
    client: ClientSession,
    headers: dict[str, str],
    grants: dict[str, str],
    method: str,
    path: str,
    params: dict[str, str],
    body: dict[str, object] | None,
    grant: str | None,
    provider: MockBucketProvider,
    in_memory_buckets_storage: InMemoryBucketsStorage,
    in_memory_credentials_storage: InMemoryCredentialsStorage,
) -> None:
    if grant:
        grants[grant] = "read" if grant == PROJECT else "write"
    async with client.request(
        method, path, params=params, json=body, headers=headers
    ) as resp:
        assert resp.status == 403, await resp.text()
        action = "write" if (method, path, params, body) in WRITE else "read"
        uris = (
            [PROJECT]
            if path in (BUCKETS, f"{BUCKETS}/import/external")
            else [f"{PROJECT}/shared", f"{PROJECT}/target"]
        )
        assert (await resp.json())["missing"] == [
            {"uri": uri, "action": action} for uri in uris
        ]
    assert not provider.created_roles
    assert not provider.created_buckets
    assert not provider.deleted_buckets
    assert not provider.public_state
    assert not (await in_memory_buckets_storage.get_bucket("target")).public
    assert (
        await in_memory_credentials_storage.get_credentials("owner-id")
    ).owner == "owner"


@pytest.mark.parametrize("read_only", [True, False])
@pytest.mark.parametrize("ids", [["allowed", "target"], ["target", "allowed"]])
async def test_ungranted_bucket_denies_credentials(
    client: ClientSession,
    headers: dict[str, str],
    grants: dict[str, str],
    provider: MockBucketProvider,
    ids: list[str],
    read_only: bool,
) -> None:
    grants["blob://test-cluster/org/other"] = "write"
    async with client.post(
        CREDS, headers=headers, json={"bucket_ids": ids, "read_only": read_only}
    ) as resp:
        assert resp.status == 403, await resp.text()
        assert {p["uri"] for p in (await resp.json())["missing"]} == {
            f"{PROJECT}/shared",
            f"{PROJECT}/target",
        }
    assert not provider.created_roles


@pytest.mark.parametrize("method", ["GET", "DELETE"])
@pytest.mark.parametrize("identifier", ["owner-id", "owner-key"])
@pytest.mark.parametrize("can_write", [False, True])
async def test_credentials_owner(
    client: ClientSession,
    headers: dict[str, str],
    grants: dict[str, str],
    method: str,
    identifier: str,
    can_write: bool,
    in_memory_credentials_storage: InMemoryCredentialsStorage,
) -> None:
    if can_write:
        grants[PROJECT] = "write"
    async with client.request(
        method,
        f"{CREDS}/{identifier}",
        headers=headers,
        params={"owner": "owner", "id": "user-id"},
    ) as resp:
        assert resp.status == 404, await resp.text()
    assert (
        await in_memory_credentials_storage.get_credentials("owner-id")
    ).owner == "owner"


@pytest.mark.parametrize("accept", ["application/json", "application/x-ndjson"])
@pytest.mark.parametrize(
    "grant",
    [
        None,
        "blob://another/org/project",
        "blob://test-cluster/another/project",
        "blob://test-cluster/org/other",
        f"{PROJECT}/target",
    ],
)
async def test_visible_only(
    client: ClientSession,
    headers: dict[str, str],
    grants: dict[str, str],
    accept: str,
    grant: str | None,
) -> None:
    if grant:
        grants[grant] = "read"
    for path, params, expected in [
        (BUCKETS, SCOPE, ["target"] if grant == f"{PROJECT}/target" else []),
        (CREDS, {"owner": "owner"}, ["user-id"]),
    ]:
        async with client.get(
            path, params=params, headers={**headers, "Accept": accept}
        ) as resp:
            assert resp.status == 200, await resp.text()
            assert resp.content_type == accept
            items = (
                await resp.json()
                if accept == "application/json"
                else [json.loads(line) async for line in resp.content]
            )
            assert [item["id"] for item in items] == expected


@pytest.mark.parametrize(
    "name", [".", "..", "../shared", "x%2Fshared", "x//shared", "/shared", ""]
)
def test_invalid_names(name: str) -> None:
    for schema in [
        Bucket(),
        ImportBucketRequest(),
        PersistentBucketsCredentialsRequest(),
    ]:
        with pytest.raises(ValidationError) as error:
            schema.load({"name": name}, partial=True)
        assert "name" in error.value.messages


@pytest.mark.parametrize(
    "key", ["../private", "./key", "x%2Fkey", "x//key", "/org/other/shared"]
)
async def test_resolved_bucket(
    client: ClientSession,
    headers: dict[str, str],
    grants: dict[str, str],
    provider: MockBucketProvider,
    monkeypatch: pytest.MonkeyPatch,
    key: str,
) -> None:
    grants[f"{PROJECT}/target"] = "read"
    sign = AsyncMock(return_value=URL("https://example.test/key"))
    monkeypatch.setattr(provider, "sign_url_for_blob", sign)
    async with client.get(
        FIND, headers=headers, params={"path": f"org/project/shared/{key}"}
    ) as resp:
        assert resp.status == 200
        assert (await resp.json())["id"] == "target"
    async with client.post(
        f"{TARGET}/sign_blob_url",
        headers=headers,
        params={**OTHER, "bucket_id": "allowed"},
        json={"key": key},
    ) as resp:
        assert resp.status == 200, await resp.text()
    sign.assert_awaited_once_with(
        bucket=ProviderBucket(BucketsProviderType.AWS, "target"),
        key=key,
        expires_in_sec=3600,
    )


async def test_read_only_token(
    client: ClientSession,
    headers: dict[str, str],
    grants: dict[str, str],
    provider: MockBucketProvider,
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    grants[f"{PROJECT}/target"] = "read"
    grants["blob://test-cluster/org/other"] = "write"
    issue = AsyncMock(return_value={"token": "test"})
    monkeypatch.setattr(provider, "get_bucket_credentials", issue)
    async with client.post(
        f"{TARGET}/make_tmp_credentials", headers=headers, params=OTHER
    ) as resp:
        assert resp.status == 200, await resp.text()
        payload = await resp.json()
        assert payload["read_only"] is True
        assert payload["bucket_id"] == "target"
    issue.assert_awaited_once_with(
        ProviderBucket(BucketsProviderType.AWS, "target"), False, "user"
    )


@pytest.mark.parametrize("method", ["PATCH", "DELETE"])
async def test_mutation_target(
    client: ClientSession,
    headers: dict[str, str],
    grants: dict[str, str],
    provider: MockBucketProvider,
    method: str,
    in_memory_buckets_storage: InMemoryBucketsStorage,
) -> None:
    grants["blob://test-cluster/org/other"] = "write"
    body = {"public": True} if method == "PATCH" else None
    async with client.request(
        method,
        f"{BUCKETS}/allowed",
        params={**SCOPE, "bucket_id": "target"},
        headers=headers,
        json=body,
    ) as resp:
        if method == "PATCH":
            assert resp.status == 200, await resp.text()
            assert (await resp.json())["id"] == "allowed"
            assert provider.public_state == {"allowed": True}
        else:
            assert resp.status == 204, await resp.text()
            assert provider.deleted_buckets == ["allowed"]
    assert not (await in_memory_buckets_storage.get_bucket("target")).public


async def test_credential_target(
    client: ClientSession,
    headers: dict[str, str],
    grants: dict[str, str],
    provider: MockBucketProvider,
) -> None:
    grants[f"{PROJECT}/target"] = "read"
    async with client.post(
        CREDS,
        headers=headers,
        params={"bucket_id": "allowed"},
        json={"bucket_ids": ["target"], "read_only": True},
    ) as resp:
        assert resp.status == 201, await resp.text()
        payload = await resp.json()
        assert [item["bucket_id"] for item in payload["credentials"]] == ["target"]
    (role,) = provider.created_roles
    (permission,) = provider.role_to_permissions[role.name]
    assert permission.bucket_name == "target"
    assert not permission.write


async def test_encoded_path(
    client: ClientSession,
    headers: dict[str, str],
    grants: dict[str, str],
) -> None:
    grants["blob://test-cluster/org/other"] = "write"
    path = URL(f"{FIND}?path=org%2Fproject%2Fshared%2Ffile", encoded=True)
    async with client.get(path, headers=headers) as resp:
        assert resp.status == 403, await resp.text()
        assert {p["uri"] for p in (await resp.json())["missing"]} == {
            f"{PROJECT}/shared",
            f"{PROJECT}/target",
        }

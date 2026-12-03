from dataclasses import replace

import pytest
from aiohttp import web
from aiohttp.test_utils import TestClient, TestServer
from apolo_kube_client import KubeConfig
from jose import jwt

from platform_buckets_api.api import create_app
from platform_buckets_api.config import (
    AWSProviderConfig,
    BucketsProviderType,
    Config,
    PlatformAuthConfig,
    ServerConfig,
)
from platform_buckets_api.storage import (
    InMemoryBucketsStorage,
    ProviderBucket,
    UserBucket,
)
from platform_buckets_api.utils import utc_now
from tests.mocks import MockBucketProvider

BUCKETS_PATH = "/api/v1/buckets/buckets"
PROJECT_URI = "blob://test-cluster/org/project"
ADMIN_PATH = "/apis/admin/v1/users/user/permissions"
AUTH_PATH = "/api/v1/users/user/permissions"
SERVICE_TOKEN = "test-service-token"


@pytest.mark.parametrize("admin_enabled", [False, True])
async def test_permission_backend(
    admin_enabled: bool,
    monkeypatch: pytest.MonkeyPatch,
    in_memory_buckets_storage: InMemoryBucketsStorage,
) -> None:
    token = jwt.encode({"identity": "user"}, "test-signing-key", algorithm="HS256")
    headers = {"Authorization": f"Bearer {token}"}
    permission_calls: list[tuple[str, str]] = []
    upstream_allowed = True
    listed_uri = f"{PROJECT_URI}/id"
    expected_permission_path = ADMIN_PATH if admin_enabled else AUTH_PATH

    async def verify_user(request: web.Request) -> web.Response:
        assert request.headers["Authorization"] == headers["Authorization"]
        return web.json_response({"name": "user"})

    async def check(request: web.Request) -> web.Response:
        permission_calls.append((request.method, request.path))
        assert request.headers["Authorization"] == f"Bearer {SERVICE_TOKEN}"
        requested = await request.json()
        if not upstream_allowed:
            return web.json_response({"missing": []}, status=403)
        missing = [
            permission
            for permission in requested
            if permission != {"uri": f"{PROJECT_URI}/id", "action": "read"}
        ]
        return web.json_response(
            {"missing": missing},
            status=403 if missing else 200,
            headers={"X-Apolo-Permissions-Evaluated": "true"},
        )

    async def list_permissions(request: web.Request) -> web.Response:
        permission_calls.append((request.method, request.path))
        assert request.headers["Authorization"] == f"Bearer {SERVICE_TOKEN}"
        if not upstream_allowed:
            return web.json_response({"error": "private upstream detail"}, status=403)
        if request.path == ADMIN_PATH:
            return web.json_response(
                {"permissions": [{"uri": listed_uri, "action": "read"}]}
            )
        return web.json_response(
            {
                "path": "/test-cluster/org/project",
                "action": "list",
                "children": {"id": {"action": "read", "children": {}}},
            }
        )

    upstream = web.Application()
    upstream.add_routes(
        [
            web.get("/api/v1/users/user", verify_user),
            web.post(f"{ADMIN_PATH}/check", check),
            web.post(f"{AUTH_PATH}/check", check),
            web.get(ADMIN_PATH, list_permissions),
            web.get(f"{AUTH_PATH}/tree", list_permissions),
        ]
    )
    bucket = UserBucket(
        id="id",
        name="visible",
        owner="user",
        org_name="org",
        project_name="project",
        created_at=utc_now(),
        provider_bucket=ProviderBucket(BucketsProviderType.AWS, "provider-bucket"),
        public=False,
    )
    await in_memory_buckets_storage.create_bucket(bucket)
    await in_memory_buckets_storage.create_bucket(
        replace(bucket, id="hidden-id", name="hidden")
    )
    monkeypatch.setattr(
        "platform_buckets_api.api.K8SBucketsStorage",
        lambda selector: in_memory_buckets_storage,
    )

    async with TestServer(upstream) as server:
        config = Config(
            server=ServerConfig(),
            platform_auth=PlatformAuthConfig(server.make_url("/"), SERVICE_TOKEN),
            kube=KubeConfig(endpoint_url="https://kubernetes.test"),
            cluster_name="test-cluster",
            bucket_provider=AWSProviderConfig(
                s3_role_arn="unused", region_name="unused"
            ),
            admin_url=server.make_url("/apis/admin/v1") if admin_enabled else None,
        )
        app = await create_app(config, _bucket_provider=MockBucketProvider())
        async with TestClient(TestServer(app)) as client:
            response = await client.get(f"{BUCKETS_PATH}/id")
            assert response.status == 401
            assert not permission_calls

            response = await client.get(f"{BUCKETS_PATH}/id", headers=headers)
            assert response.status == 200
            assert (await response.json())["id"] == "id"

            response = await client.get(f"{BUCKETS_PATH}/hidden-id", headers=headers)
            assert response.status == 403
            assert await response.json() == {
                "missing": [
                    {"uri": f"{PROJECT_URI}/hidden", "action": "read"},
                    {"uri": f"{PROJECT_URI}/hidden-id", "action": "read"},
                ]
            }

            project = {"org_name": "org", "project_name": "project"}
            response = await client.get(BUCKETS_PATH, params=project, headers=headers)
            assert response.status == 200
            assert [item["id"] for item in await response.json()] == ["id"]

            response = await client.post(
                f"{BUCKETS_PATH}/id/make_tmp_credentials", headers=headers
            )
            assert response.status == 200
            assert (await response.json())["read_only"]

            response = await client.post(
                "/api/v1/buckets/persistent_credentials",
                headers=headers,
                json={"bucket_ids": ["id"], "read_only": False},
            )
            assert response.status == 403

            list_path = ADMIN_PATH if admin_enabled else f"{AUTH_PATH}/tree"
            assert permission_calls == [
                ("POST", f"{expected_permission_path}/check"),
                ("POST", f"{expected_permission_path}/check"),
                ("GET", list_path),
                ("POST", f"{expected_permission_path}/check"),
                ("GET", list_path),
                ("POST", f"{expected_permission_path}/check"),
            ]

            if admin_enabled:
                for delimiter in ("?", "#"):
                    listed_uri = f"{PROJECT_URI}{delimiter}unexpected"
                    response = await client.get(
                        BUCKETS_PATH, params=project, headers=headers
                    )
                    assert response.status == 502

                upstream_allowed = False
                response = await client.get(f"{BUCKETS_PATH}/id", headers=headers)
                assert response.status == 502
                response = await client.get(
                    BUCKETS_PATH, params=project, headers=headers
                )
                assert response.status == 502
                assert "private upstream detail" not in await response.text()

import json
from collections.abc import AsyncIterator, Awaitable, Callable
from datetime import datetime
from typing import Any, Protocol

import aiohttp
import pytest
from aiohttp.web import HTTPOk
from aiohttp.web_exceptions import (
    HTTPBadRequest,
    HTTPConflict,
    HTTPCreated,
    HTTPForbidden,
    HTTPNoContent,
    HTTPNotFound,
    HTTPUnauthorized,
    HTTPUnprocessableEntity,
)
from neuro_auth_client import AuthClient, Permission
from yarl import URL

from platform_buckets_api.utils import utc_now

from .auth import UserFactory, _User
from .conftest import BucketsApiEndpoints


@pytest.fixture
async def grant_project_permission(
    auth_client: AuthClient,
    token_factory: Callable[[str], str],
    admin_token: str,
    cluster_name: str,
    org_name: str,
) -> AsyncIterator[Callable[[_User, str, str, str], Awaitable[None]]]:
    async def _grant(
        user: _User,
        project_name: str,
        action: str = "read",
        org_name: str = org_name,
    ) -> None:
        uri = f"blob://{cluster_name}/{org_name}/{project_name}"
        permission = Permission(uri=uri, action=action)
        await auth_client.grant_user_permissions(user.name, [permission], admin_token)

    yield _grant


class TestApi:
    async def test_ping(
        self, buckets_api: BucketsApiEndpoints, client: aiohttp.ClientSession
    ) -> None:
        async with client.get(buckets_api.ping_url) as resp:
            assert resp.status == HTTPOk.status_code
            text = await resp.text()
            assert text == "Pong"

    async def test_secured_ping(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        admin_token: str,
    ) -> None:
        headers = {"Authorization": f"Bearer {admin_token}"}
        async with client.get(buckets_api.secured_ping_url, headers=headers) as resp:
            assert resp.status == HTTPOk.status_code
            text = await resp.text()
            assert text == "Secured Pong"

    async def test_secured_ping_no_token_provided_unauthorized(
        self, buckets_api: BucketsApiEndpoints, client: aiohttp.ClientSession
    ) -> None:
        url = buckets_api.secured_ping_url
        async with client.get(url) as resp:
            assert resp.status == HTTPUnauthorized.status_code

    async def test_secured_ping_non_existing_token_unauthorized(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        token_factory: Callable[[str], str],
    ) -> None:
        url = buckets_api.secured_ping_url
        token = token_factory("non-existing-user")
        headers = {"Authorization": f"Bearer {token}"}
        async with client.get(url, headers=headers) as resp:
            assert resp.status == HTTPUnauthorized.status_code

    class BucketFactory(Protocol):
        async def __call__(
            self,
            name: str | None,
            user: _User,
            project_name: str = "test-project",
            org_name: str = "test-org",
        ) -> dict[str, Any]:
            pass

    @pytest.fixture()
    async def make_bucket(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        org_name: str,
        project_name: str,
    ) -> BucketFactory:
        async def _factory(
            name: str | None,
            user: _User,
            project_name: str = project_name,
            org_name: str = org_name,
        ) -> dict[str, Any]:
            payload = {
                "name": name,
                "project_name": project_name,
                "org_name": org_name,
            }
            async with client.post(
                buckets_api.buckets_url,
                headers=user.headers,
                json=payload,
            ) as resp:
                assert resp.status == HTTPCreated.status_code, await resp.text()
                return await resp.json()

        return _factory

    @pytest.fixture()
    async def import_bucket(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        org_name: str,
        project_name: str,
    ) -> BucketFactory:
        async def _factory(
            name: str | None,
            user: _User,
            project_name: str = project_name,
            org_name: str = org_name,
        ) -> dict[str, Any]:
            payload = {
                "name": name,
                "project_name": project_name,
                "provider_bucket_name": f"in-provider-{name}",
                "provider": "aws",
                "credentials": {"key": f"key-for-{name}"},
                "org_name": org_name,
            }
            async with client.post(
                buckets_api.bucket_import_url,
                headers=user.headers,
                json=payload,
            ) as resp:
                assert resp.status == HTTPCreated.status_code, await resp.text()
                return await resp.json()

        return _factory

    CredentialsFactory = Callable[
        [str | None, _User, list[str]], Awaitable[dict[str, Any]]
    ]
    CredentialsFactoryWithReadOnly = Callable[
        [str | None, _User, list[str], bool], Awaitable[dict[str, Any]]
    ]

    @pytest.fixture()
    async def make_credentials(
        self, buckets_api: BucketsApiEndpoints, client: aiohttp.ClientSession
    ) -> CredentialsFactory:
        async def _factory(
            name: str | None,
            user: _User,
            bucket_ids: list[str],
            read_only: bool = False,
        ) -> dict[str, Any]:
            async with client.post(
                buckets_api.credentials_url,
                headers=user.headers,
                json={
                    "name": name,
                    "bucket_ids": bucket_ids,
                    "read_only": read_only,
                },
            ) as resp:
                assert resp.status == HTTPCreated.status_code, await resp.text()
                return await resp.json()

        return _factory

    async def test_create_bucket(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
        org_name: str,
        project_name: str,
    ) -> None:
        before = utc_now()
        payload = await make_bucket("test-bucket", regular_user)
        after = utc_now()
        assert "id" in payload
        assert payload["name"] == "test-bucket"
        assert payload["provider"] in ("aws", "minio")
        assert payload["owner"] == regular_user.name
        assert payload["project_name"] == project_name
        assert payload["org_name"] == org_name
        assert not payload["imported"]
        assert before <= datetime.fromisoformat(payload["created_at"]) <= after

    async def test_create_bucket_same_name_different_project(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        make_bucket: BucketFactory,
        regular_user_factory: UserFactory,
        org_name: str,
    ) -> None:
        regular_user1 = await regular_user_factory(
            org_name=org_name, project_name="test-project1"
        )
        bucket1 = await make_bucket(
            "test-bucket", regular_user1, project_name="test-project1"
        )
        assert bucket1["name"] == "test-bucket"
        assert bucket1["owner"] == regular_user1.name
        assert bucket1["project_name"] == "test-project1"

        regular_user2 = await regular_user_factory(
            org_name=org_name, project_name="test-project2"
        )
        bucket2 = await make_bucket(
            "test-bucket", regular_user2, project_name="test-project2"
        )
        assert bucket2["id"] != bucket1["id"]
        assert bucket2["name"] == "test-bucket"
        assert bucket2["owner"] == regular_user2.name
        assert bucket2["project_name"] == "test-project2"

    async def test_create_bucket_with_org(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user_factory: UserFactory,
        make_bucket: BucketFactory,
        org_name: str,
    ) -> None:
        regular_user = await regular_user_factory(org_name=org_name)
        before = utc_now()
        payload = await make_bucket("test-bucket", regular_user, org_name=org_name)
        after = utc_now()
        assert "id" in payload
        assert payload["name"] == "test-bucket"
        assert payload["provider"] in ("aws", "minio")
        assert payload["owner"] == regular_user.name
        assert payload["org_name"] == org_name
        assert not payload["imported"]
        assert before <= datetime.fromisoformat(payload["created_at"]) <= after

    async def test_create_bucket_when_disabled(
        self,
        buckets_api_creation_disabled: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
    ) -> None:
        async with client.post(
            buckets_api_creation_disabled.buckets_url,
            headers=regular_user.headers,
            json={
                "name": "anything",
            },
        ) as resp:
            assert resp.status == HTTPUnprocessableEntity.status_code, await resp.text()
            error = await resp.json()
            assert error["code"] == "disabled"

    async def test_import_bucket(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        import_bucket: BucketFactory,
    ) -> None:
        before = utc_now()
        payload = await import_bucket("test-bucket", regular_user)
        after = utc_now()
        assert "id" in payload
        assert payload["name"] == "test-bucket"
        assert payload["provider"] == "aws"
        assert payload["owner"] == regular_user.name
        assert payload["imported"]
        assert before <= datetime.fromisoformat(payload["created_at"]) <= after

    async def test_import_bucket_with_org(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user_factory: UserFactory,
        import_bucket: BucketFactory,
        org_name: str,
    ) -> None:
        regular_user = await regular_user_factory(org_name=org_name)
        before = utc_now()
        payload = await import_bucket("test-bucket", regular_user, org_name=org_name)
        after = utc_now()
        assert "id" in payload
        assert payload["name"] == "test-bucket"
        assert payload["provider"] == "aws"
        assert payload["owner"] == regular_user.name
        assert payload["org_name"] == org_name
        assert payload["imported"]
        assert before <= datetime.fromisoformat(payload["created_at"]) <= after

    async def test_make_bucket_tmp_credentials(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
        project_name: str,
    ) -> None:
        create_resp = await make_bucket("test-bucket", regular_user)
        async with client.post(
            buckets_api.bucket_make_tmp_credentials_url(create_resp["id"]),
            headers=regular_user.headers,
            params={
                "org_name": create_resp["org_name"],
                "project_name": create_resp["project_name"],
            },
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload["bucket_id"] == create_resp["id"]
            assert payload["provider"] == create_resp["provider"]
            assert not payload["read_only"]
            assert project_name in payload["credentials"]["bucket_name"]

    async def test_make_bucket_tmp_credentials_readonly(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        regular_user2: _User,
        grant_project_permission: Callable[[_User, str, str, str], Awaitable[None]],
        make_bucket: BucketFactory,
        org_name: str,
    ) -> None:
        create_resp = await make_bucket(
            "test-bucket",
            regular_user,
            org_name=org_name,
            project_name=regular_user.name,
        )
        await grant_project_permission(
            regular_user2, create_resp["project_name"], "read", create_resp["org_name"]
        )
        async with client.post(
            buckets_api.bucket_make_tmp_credentials_url(create_resp["id"]),
            headers=regular_user2.headers,
            params={
                "org_name": create_resp["org_name"],
                "project_name": create_resp["project_name"],
            },
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload["bucket_id"] == create_resp["id"]
            assert payload["provider"] == create_resp["provider"]
            assert payload["read_only"]
            assert regular_user.name in payload["credentials"]["bucket_name"]

    async def test_imported_bucket_tmp_credentials(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        import_bucket: BucketFactory,
    ) -> None:
        create_resp = await import_bucket("test-bucket", regular_user)
        async with client.post(
            buckets_api.bucket_make_tmp_credentials_url(create_resp["id"]),
            headers=regular_user.headers,
            params={
                "org_name": create_resp["org_name"],
                "project_name": create_resp["project_name"],
            },
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload["bucket_id"] == create_resp["id"]
            assert payload["provider"] == create_resp["provider"]
            assert not payload["read_only"]
            assert payload["credentials"]["bucket_name"] == "in-provider-test-bucket"
            assert payload["credentials"]["key"] == "key-for-test-bucket"

    async def test_imported_bucket_tmp_credentials_readonly(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        regular_user2: _User,
        grant_project_permission: Callable[[_User, str, str, str], Awaitable[None]],
        import_bucket: BucketFactory,
    ) -> None:
        create_resp = await import_bucket("test-bucket", regular_user)
        await grant_project_permission(
            regular_user2, create_resp["project_name"], "read", create_resp["org_name"]
        )
        async with client.post(
            buckets_api.bucket_make_tmp_credentials_url(create_resp["id"]),
            headers=regular_user2.headers,
            params={
                "org_name": create_resp["org_name"],
                "project_name": create_resp["project_name"],
            },
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload["bucket_id"] == create_resp["id"]
            assert payload["provider"] == create_resp["provider"]
            assert payload["read_only"]
            assert payload["credentials"]["bucket_name"] == "in-provider-test-bucket"
            assert payload["credentials"]["key"] == "key-for-test-bucket"

    async def test_make_signed_url(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
    ) -> None:
        create_resp = await make_bucket("test-bucket", regular_user)
        async with client.post(
            buckets_api.bucket_sign_blob_url(create_resp["id"]),
            headers=regular_user.headers,
            params={
                "org_name": create_resp["org_name"],
                "project_name": create_resp["project_name"],
            },
            json={"key": "some/file"},
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert URL(payload["url"])

    async def test_make_bucket_public_non_public(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
    ) -> None:
        create_resp = await make_bucket("test-bucket", regular_user)
        async with client.patch(
            buckets_api.bucket_url(create_resp["id"]),
            headers=regular_user.headers,
            params={
                "org_name": create_resp["org_name"],
                "project_name": create_resp["project_name"],
            },
            json={"public": True},
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload["public"]
        async with client.patch(
            buckets_api.bucket_url(create_resp["id"]),
            headers=regular_user.headers,
            params={
                "org_name": create_resp["org_name"],
                "project_name": create_resp["project_name"],
            },
            json={"public": False},
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert not payload["public"]

    async def test_create_bucket_duplicate(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
    ) -> None:
        bucket = await make_bucket("test-bucket", regular_user)
        async with client.post(
            buckets_api.buckets_url,
            headers=regular_user.headers,
            json={
                "name": "test-bucket",
                "project_name": bucket["project_name"],
                "org_name": bucket["org_name"],
            },
        ) as resp:
            assert resp.status == HTTPConflict.status_code, await resp.text()
            payload = await resp.json()
            assert payload["code"] == "unique"

    async def test_get_bucket(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
    ) -> None:
        create_resp = await make_bucket("test-bucket", regular_user)
        async with client.get(
            buckets_api.bucket_url(create_resp["id"]),
            headers=regular_user.headers,
            params={
                "org_name": create_resp["org_name"],
                "project_name": create_resp["project_name"],
            },
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload == create_resp

    async def test_get_bucket_with_org(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user_factory: UserFactory,
        make_bucket: BucketFactory,
        org_name: str,
    ) -> None:
        regular_user = await regular_user_factory(org_name=org_name)
        create_resp = await make_bucket("test-bucket", regular_user, org_name=org_name)
        async with client.get(
            buckets_api.bucket_url(create_resp["id"]),
            headers=regular_user.headers,
            params={
                "org_name": create_resp["org_name"],
                "project_name": create_resp["project_name"],
            },
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload == create_resp

    async def test_get_bucket_by_name(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
    ) -> None:
        create_resp = await make_bucket("test-bucket", regular_user)
        async with client.get(
            buckets_api.bucket_url("test-bucket"),
            headers=regular_user.headers,
            params={
                "project_name": create_resp["project_name"],
                "org_name": create_resp["org_name"],
            },
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload == create_resp

    async def test_get_bucket_by_name__bad_request(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        org_name: str,
        project_name: str,
    ) -> None:
        # no org name
        async with client.get(
            buckets_api.bucket_url("test-bucket"),
            headers=regular_user.headers,
            params={"owner": regular_user.name},
        ) as resp:
            response = await resp.json()
            assert resp.status == HTTPBadRequest.status_code, await resp.text()
            assert response["error"] == "org_name must be provided"

        # both project name and owner passed
        async with client.get(
            buckets_api.bucket_url("test-bucket"),
            headers=regular_user.headers,
            params={
                "owner": regular_user.name,
                "project_name": project_name,
                "org_name": org_name,
            },
        ) as resp:
            response = await resp.json()
            assert resp.status == HTTPBadRequest.status_code, await resp.text()
            assert response["error"] == "owner cannot be specified with project_name"

    async def test_get_bucket_by_path(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user_factory: UserFactory,
        make_bucket: BucketFactory,
        org_name: str,
    ) -> None:
        regular_user = await regular_user_factory(org_name=org_name)
        create_resp = await make_bucket("test-bucket", regular_user, org_name=org_name)
        project_name = create_resp["project_name"]
        async with client.get(
            buckets_api.bucket_by_path,
            params={"path": f"{org_name}/{project_name}/test-bucket"},
            headers=regular_user.headers,
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload == create_resp

    async def test_get_bucket_not_found(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
        org_name: str,
        project_name: str,
    ) -> None:
        async with client.get(
            buckets_api.bucket_url("test-bucket"),
            headers=regular_user.headers,
            params={"org_name": org_name, "project_name": project_name},
        ) as resp:
            assert resp.status == HTTPNotFound.status_code, await resp.text()

    async def test_list_buckets(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
        org_name: str,
        project_name: str,
    ) -> None:
        buckets_data = []
        for index in range(5):
            bucket_data = await make_bucket(f"test-bucket-{index}", regular_user)
            buckets_data.append(bucket_data)
        for index in range(5):
            bucket_data = await make_bucket(None, regular_user)
            buckets_data.append(bucket_data)
        async with client.get(
            buckets_api.buckets_url,
            headers=regular_user.headers,
            params={"org_name": org_name, "project_name": project_name},
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert len(payload) == len(buckets_data)
            for bucket_data in buckets_data:
                assert bucket_data in payload

    async def test_list_buckets_org_level(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user_factory: UserFactory,
        make_bucket: BucketFactory,
        org_name: str,
        project_name: str,
    ) -> None:
        user1 = await regular_user_factory(org_name=org_name)
        user2 = await regular_user_factory(org_name=org_name)
        user3 = await regular_user_factory(org_name=org_name, org_level=True)
        bucket1 = await make_bucket("bucket-1", user1, org_name=org_name)
        bucket2 = await make_bucket("bucket-2", user2, org_name=org_name)
        buckets_data = [bucket1, bucket2]
        async with client.get(
            buckets_api.buckets_url,
            headers=user3.headers,
            params={"org_name": org_name, "project_name": project_name},
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert len(payload) == len(buckets_data)
            for bucket_data in buckets_data:
                assert bucket_data in payload

    async def test_list_buckets_in_org(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user_factory: UserFactory,
        make_bucket: BucketFactory,
        org_name: str,
        project_name: str,
    ) -> None:
        user = await regular_user_factory(org_name=org_name)
        bucket = await make_bucket("bucket-1", user, org_name=org_name)
        async with client.get(
            buckets_api.buckets_url,
            headers=user.headers,
            params={"org_name": org_name, "project_name": project_name},
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload == [bucket]
        async with client.get(
            buckets_api.buckets_url,
            headers=user.headers,
            params={"org_name": "other-test-org", "project_name": project_name},
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload == []

    async def test_list_buckets_in_project(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user_factory: UserFactory,
        make_bucket: BucketFactory,
        org_name: str,
        project_name: str,
    ) -> None:
        user = await regular_user_factory(org_name=org_name)
        bucket = await make_bucket("bucket-1", user)
        async with client.get(
            buckets_api.buckets_url,
            headers=user.headers,
            params={"project_name": project_name, "org_name": org_name},
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload == [bucket]
        async with client.get(
            buckets_api.buckets_url,
            headers=user.headers,
            params={"project_name": "other-test-project", "org_name": org_name},
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload == []

    async def test_list_buckets_ndjson(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
        org_name: str,
        project_name: str,
    ) -> None:
        headers = {"Accept": "application/x-ndjson"}
        async with client.get(
            buckets_api.buckets_url,
            headers={**regular_user.headers, **headers},
            params={"org_name": org_name, "project_name": project_name},
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = []
            async for line in resp.content:
                payload.append(json.loads(line))
            assert payload == []

        buckets_data = []
        for index in range(5):
            bucket_data = await make_bucket(f"test-bucket-{index}", regular_user)
            buckets_data.append(bucket_data)

        async with client.get(
            buckets_api.buckets_url,
            headers={**regular_user.headers, **headers},
            params={"org_name": org_name, "project_name": project_name},
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = []
            async for line in resp.content:
                payload.append(json.loads(line))
            assert len(payload) == len(buckets_data)
            for bucket_data in buckets_data:
                assert bucket_data in payload

    async def test_delete_bucket(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
    ) -> None:
        data = await make_bucket("test-bucket", regular_user)
        async with client.delete(
            buckets_api.bucket_url(data["id"]),
            headers=regular_user.headers,
            params={
                "org_name": data["org_name"],
                "project_name": data["project_name"],
            },
        ) as resp:
            assert resp.status == HTTPNoContent.status_code, await resp.text()
        async with client.get(
            buckets_api.buckets_url,
            headers=regular_user.headers,
            params={"org_name": data["org_name"], "project_name": data["project_name"]},
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload == []

    async def test_delete_bucket_with_credentials(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
        make_credentials: CredentialsFactory,
    ) -> None:
        bucket1 = await make_bucket("test-bucket1", regular_user)
        bucket2 = await make_bucket("test-bucket2", regular_user)

        creds1 = await make_credentials(
            "test-creds1", regular_user, [bucket1["id"], bucket2["id"]]
        )
        creds2 = await make_credentials("test-creds2", regular_user, [bucket1["id"]])
        creds3 = await make_credentials("test-creds3", regular_user, [bucket2["id"]])
        async with client.delete(
            buckets_api.bucket_url(bucket1["id"]),
            headers=regular_user.headers,
            params={
                "org_name": bucket1["org_name"],
                "project_name": bucket1["project_name"],
            },
        ) as resp:
            assert resp.status == HTTPNoContent.status_code, await resp.text()

        # Creds to multiple buckets - bucket removed from list
        async with client.get(
            buckets_api.credential_url(creds1["id"]),
            headers=regular_user.headers,
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert len(payload["credentials"]) == 1
            assert payload["credentials"][0]["bucket_id"] == bucket2["id"]

        # Creds to single buckets - creds removed
        async with client.get(
            buckets_api.credential_url(creds2["id"]),
            headers=regular_user.headers,
        ) as resp:
            assert resp.status == HTTPNotFound.status_code, await resp.text()

        # Creds to different buckets - nothing changed
        async with client.get(
            buckets_api.credential_url(creds3["id"]),
            headers=regular_user.headers,
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload == creds3

    async def test_delete_bucket_by_name(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
    ) -> None:
        created = await make_bucket("test-bucket", regular_user)
        async with client.delete(
            buckets_api.bucket_url("test-bucket"),
            headers=regular_user.headers,
            params={
                "project_name": created["project_name"],
                "org_name": created["org_name"],
            },
        ) as resp:
            assert resp.status == HTTPNoContent.status_code, await resp.text()
        async with client.get(
            buckets_api.buckets_url,
            headers=regular_user.headers,
            params={
                "org_name": created["org_name"],
                "project_name": created["project_name"],
            },
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload == []

    async def test_delete_bucket_not_existing(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        org_name: str,
        project_name: str,
    ) -> None:
        async with client.delete(
            buckets_api.bucket_url("test-bucket"),
            headers=regular_user.headers,
            params={"org_name": org_name, "project_name": project_name},
        ) as resp:
            assert resp.status == HTTPNotFound.status_code, await resp.text()

    async def test_cannot_get_another_user_bucket(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        regular_user2: _User,
        make_bucket: BucketFactory,
        org_name: str,
    ) -> None:
        create_resp = await make_bucket(
            "test-bucket",
            regular_user,
            org_name=org_name,
            project_name=regular_user.name,
        )
        async with client.get(
            buckets_api.bucket_url(create_resp["id"]),
            headers=regular_user2.headers,
            params={
                "org_name": create_resp["org_name"],
                "project_name": create_resp["project_name"],
            },
        ) as resp:
            assert resp.status == HTTPForbidden.status_code, await resp.text()

    async def test_cannot_list_another_user_bucket(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        regular_user2: _User,
        make_bucket: BucketFactory,
        org_name: str,
    ) -> None:
        await make_bucket(
            "test-bucket",
            regular_user,
            org_name=org_name,
            project_name=regular_user.name,
        )
        async with client.get(
            buckets_api.buckets_url,
            headers=regular_user2.headers,
            params={"org_name": org_name, "project_name": regular_user.name},
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            assert await resp.json() == []

    async def test_cannot_delete_another_user_bucket(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        regular_user2: _User,
        make_bucket: BucketFactory,
        org_name: str,
    ) -> None:
        create_resp = await make_bucket(
            "test-bucket",
            regular_user,
            org_name=org_name,
            project_name=regular_user.name,
        )
        async with client.delete(
            buckets_api.bucket_url(create_resp["id"]),
            headers=regular_user2.headers,
            params={
                "org_name": create_resp["org_name"],
                "project_name": create_resp["project_name"],
            },
        ) as resp:
            assert resp.status == HTTPForbidden.status_code, await resp.text()

    async def test_can_get_shared_bucket(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        regular_user2: _User,
        grant_project_permission: Callable[[_User, str, str, str], Awaitable[None]],
        make_bucket: BucketFactory,
    ) -> None:
        create_resp = await make_bucket("test-bucket1", regular_user)
        await grant_project_permission(
            regular_user2, create_resp["project_name"], "read", create_resp["org_name"]
        )
        async with client.get(
            buckets_api.bucket_url(create_resp["id"]),
            headers=regular_user2.headers,
            params={
                "org_name": create_resp["org_name"],
                "project_name": create_resp["project_name"],
            },
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()

        async with client.get(
            buckets_api.buckets_url,
            headers=regular_user2.headers,
            params={
                "org_name": create_resp["org_name"],
                "project_name": create_resp["project_name"],
            },
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            assert len(await resp.json()) == 1

    async def test_can_get_shared_bucket_by_name(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        regular_user2: _User,
        grant_project_permission: Callable[[_User, str, str, str], Awaitable[None]],
        make_bucket: BucketFactory,
    ) -> None:
        create_resp1 = await make_bucket("test-bucket1", regular_user)
        await grant_project_permission(
            regular_user2,
            create_resp1["project_name"],
            "read",
            create_resp1["org_name"],
        )
        async with client.get(
            buckets_api.bucket_url(create_resp1["name"]),
            params={
                "project_name": create_resp1["project_name"],
                "org_name": create_resp1["org_name"],
            },
            headers=regular_user2.headers,
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()

    async def test_can_delete_only_shared_for_write_bucket(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        regular_user2: _User,
        grant_project_permission: Callable[[_User, str, str, str], Awaitable[None]],
        make_bucket: BucketFactory,
    ) -> None:
        create_resp1 = await make_bucket("test-bucket1", regular_user)
        create_resp2 = await make_bucket("test-bucket2", regular_user)
        await grant_project_permission(
            regular_user2,
            create_resp2["project_name"],
            "read",
            create_resp2["org_name"],
        )
        async with client.delete(
            buckets_api.bucket_url(create_resp1["id"]),
            headers=regular_user2.headers,
            params={
                "org_name": create_resp1["org_name"],
                "project_name": create_resp1["project_name"],
            },
        ) as resp:
            assert resp.status == HTTPForbidden.status_code, await resp.text()
        await grant_project_permission(
            regular_user2,
            create_resp2["project_name"],
            "write",
            create_resp2["org_name"],
        )
        async with client.delete(
            buckets_api.bucket_url(create_resp2["id"]),
            headers=regular_user2.headers,
            params={
                "org_name": create_resp2["org_name"],
                "project_name": create_resp2["project_name"],
            },
        ) as resp:
            assert resp.status == HTTPNoContent.status_code, await resp.text()

    async def test_create_credentials(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
        make_credentials: CredentialsFactory,
    ) -> None:
        bucket1 = await make_bucket("test-bucket1", regular_user)
        bucket2 = await make_bucket("test-bucket2", regular_user)
        payload = await make_credentials(
            "test-creds", regular_user, [bucket1["id"], bucket2["id"]]
        )
        assert payload["id"]
        assert payload["name"] == "test-creds"
        assert payload["owner"] == regular_user.name
        assert not payload["read_only"]
        assert len(payload["credentials"]) == 2
        bucket1_creds, bucket2_creds = payload["credentials"]
        if bucket1_creds["bucket_id"] == bucket2["id"]:
            bucket1_creds, bucket2_creds = bucket2_creds, bucket1_creds
        assert bucket1_creds["bucket_id"] == bucket1["id"]
        assert bucket1_creds["provider"] == bucket1["provider"]
        assert bucket1["org_name"] in bucket1_creds["credentials"]["bucket_name"]

        assert bucket2_creds["bucket_id"] == bucket2["id"]
        assert bucket2_creds["provider"] == bucket2["provider"]
        assert bucket2["org_name"] in bucket2_creds["credentials"]["bucket_name"]

    async def test_create_credentials_when_disabled(
        self,
        buckets_api_creation_disabled: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
    ) -> None:
        async with client.post(
            buckets_api_creation_disabled.credentials_url,
            headers=regular_user.headers,
            json={
                "name": "any",
                "bucket_ids": ["1", "2", "3"],
                "read_only": False,
            },
        ) as resp:
            assert resp.status == HTTPUnprocessableEntity.status_code, await resp.text()
            error = await resp.json()
            assert error["code"] == "disabled"

    async def test_create_credentials_read_only(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
        make_credentials: CredentialsFactoryWithReadOnly,
    ) -> None:
        bucket1 = await make_bucket("test-bucket1", regular_user)
        bucket2 = await make_bucket("test-bucket2", regular_user)
        payload = await make_credentials(
            "test-creds", regular_user, [bucket1["id"], bucket2["id"]], True
        )
        assert payload["id"]
        assert payload["name"] == "test-creds"
        assert payload["owner"] == regular_user.name
        assert payload["read_only"]
        assert len(payload["credentials"]) == 2
        bucket1_creds, bucket2_creds = payload["credentials"]
        if bucket1_creds["bucket_id"] == bucket2["id"]:
            bucket1_creds, bucket2_creds = bucket2_creds, bucket1_creds
        assert bucket1_creds["bucket_id"] == bucket1["id"]
        assert bucket1_creds["provider"] == bucket1["provider"]
        assert bucket1["org_name"] in bucket1_creds["credentials"]["bucket_name"]

        assert bucket2_creds["bucket_id"] == bucket2["id"]
        assert bucket2_creds["provider"] == bucket2["provider"]
        assert bucket2["org_name"] in bucket2_creds["credentials"]["bucket_name"]

    async def test_cannot_create_credential_for_imported_bucket(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        import_bucket: BucketFactory,
        make_credentials: CredentialsFactory,
    ) -> None:
        bucket = await import_bucket("test-bucket", regular_user)
        async with client.post(
            buckets_api.credentials_url,
            headers=regular_user.headers,
            json={
                "name": "test-creds",
                "bucket_ids": [bucket["id"]],
            },
        ) as resp:
            assert resp.status == HTTPBadRequest.status_code

    async def test_get_credentials(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
        make_credentials: CredentialsFactory,
    ) -> None:
        bucket1 = await make_bucket("test-bucket1", regular_user)
        bucket2 = await make_bucket("test-bucket2", regular_user)
        create_resp = await make_credentials(
            "test-creds", regular_user, [bucket1["id"], bucket2["id"]]
        )
        async with client.get(
            buckets_api.credential_url(create_resp["id"]),
            headers=regular_user.headers,
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload == create_resp

    async def test_get_credentials_by_name(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
        make_credentials: CredentialsFactory,
    ) -> None:
        bucket1 = await make_bucket("test-bucket1", regular_user)
        bucket2 = await make_bucket("test-bucket2", regular_user)
        create_resp = await make_credentials(
            "test_credentials", regular_user, [bucket1["id"], bucket2["id"]]
        )
        async with client.get(
            buckets_api.credential_url("test_credentials"),
            headers=regular_user.headers,
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload == create_resp

    async def test_get_credentials_not_found(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
    ) -> None:
        async with client.get(
            buckets_api.credential_url("test_credentials"),
            headers=regular_user.headers,
        ) as resp:
            assert resp.status == HTTPNotFound.status_code, await resp.text()

    async def test_list_credentials(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
        make_credentials: CredentialsFactory,
    ) -> None:
        bucket1 = await make_bucket("test-bucket1", regular_user)
        bucket2 = await make_bucket("test-bucket2", regular_user)
        credentials_list = []
        for index in range(5):
            credentials_data = await make_credentials(
                f"test-creds-{index}", regular_user, [bucket1["id"], bucket2["id"]]
            )
            credentials_list.append(credentials_data)
        for index in range(5):
            credentials_data = await make_credentials(
                None, regular_user, [bucket1["id"], bucket2["id"]]
            )
            credentials_list.append(credentials_data)
        async with client.get(
            buckets_api.credentials_url,
            headers=regular_user.headers,
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert len(payload) == len(credentials_list)
            for credentials_data in credentials_list:
                assert credentials_data in payload

    async def test_list_credentials_ndjson(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
        make_credentials: CredentialsFactory,
    ) -> None:
        headers = {"Accept": "application/x-ndjson"}
        async with client.get(
            buckets_api.credentials_url,
            headers={**regular_user.headers, **headers},
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = []
            async for line in resp.content:
                payload.append(json.loads(line))
            assert payload == []

        bucket1 = await make_bucket("test-bucket1", regular_user)
        bucket2 = await make_bucket("test-bucket2", regular_user)
        credentials_list = []
        for index in range(5):
            credentials_data = await make_credentials(
                f"test-creds-{index}", regular_user, [bucket1["id"], bucket2["id"]]
            )
            credentials_list.append(credentials_data)
        for index in range(5):
            credentials_data = await make_credentials(
                None, regular_user, [bucket1["id"], bucket2["id"]]
            )
            credentials_list.append(credentials_data)

        async with client.get(
            buckets_api.credentials_url,
            headers={**regular_user.headers, **headers},
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = []
            async for line in resp.content:
                payload.append(json.loads(line))
            assert len(payload) == len(credentials_list)
            for credentials_data in credentials_list:
                assert credentials_data in payload

    async def test_delete_credentials(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
        make_credentials: CredentialsFactory,
    ) -> None:
        bucket1 = await make_bucket("test-bucket1", regular_user)
        bucket2 = await make_bucket("test-bucket2", regular_user)
        data = await make_credentials(
            "test_credentials", regular_user, [bucket1["id"], bucket2["id"]]
        )
        async with client.delete(
            buckets_api.credential_url(data["id"]),
            headers=regular_user.headers,
        ) as resp:
            assert resp.status == HTTPNoContent.status_code, await resp.text()
        async with client.get(
            buckets_api.credentials_url,
            headers=regular_user.headers,
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload == []

    async def test_delete_credentials_by_name(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_bucket: BucketFactory,
        make_credentials: CredentialsFactory,
    ) -> None:
        bucket1 = await make_bucket("test-bucket1", regular_user)
        bucket2 = await make_bucket("test-bucket2", regular_user)
        await make_credentials(
            "test_credentials", regular_user, [bucket1["id"], bucket2["id"]]
        )
        async with client.delete(
            buckets_api.credential_url("test_credentials"),
            headers=regular_user.headers,
        ) as resp:
            assert resp.status == HTTPNoContent.status_code, await resp.text()
        async with client.get(
            buckets_api.credentials_url,
            headers=regular_user.headers,
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            payload = await resp.json()
            assert payload == []

    async def test_delete_credentials_not_existing(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        make_credentials: BucketFactory,
    ) -> None:
        async with client.delete(
            buckets_api.credential_url("test_credentials"),
            headers=regular_user.headers,
        ) as resp:
            assert resp.status == HTTPNotFound.status_code, await resp.text()

    async def test_cannot_get_another_user_credentials(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        regular_user2: _User,
        make_bucket: BucketFactory,
        make_credentials: CredentialsFactory,
    ) -> None:
        bucket1 = await make_bucket("test-bucket1", regular_user)
        bucket2 = await make_bucket("test-bucket2", regular_user)
        create_resp = await make_credentials(
            "test_credentials", regular_user, [bucket1["id"], bucket2["id"]]
        )
        async with client.get(
            buckets_api.credential_url(create_resp["id"]),
            headers=regular_user2.headers,
        ) as resp:
            assert resp.status == HTTPNotFound.status_code, await resp.text()

    async def test_cannot_list_another_user_credentials(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        regular_user2: _User,
        make_bucket: BucketFactory,
        make_credentials: CredentialsFactory,
    ) -> None:
        bucket1 = await make_bucket("test-bucket1", regular_user)
        bucket2 = await make_bucket("test-bucket2", regular_user)
        await make_credentials(
            "test_credentials", regular_user, [bucket1["id"], bucket2["id"]]
        )
        async with client.get(
            buckets_api.credentials_url,
            headers=regular_user2.headers,
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            assert await resp.json() == []

    async def test_cannot_delete_another_user_credentials(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        regular_user2: _User,
        make_bucket: BucketFactory,
        make_credentials: CredentialsFactory,
    ) -> None:
        bucket1 = await make_bucket("test-bucket1", regular_user)
        bucket2 = await make_bucket("test-bucket2", regular_user)
        create_resp = await make_credentials(
            "test_credentials", regular_user, [bucket1["id"], bucket2["id"]]
        )
        async with client.delete(
            buckets_api.credential_url(create_resp["id"]),
            headers=regular_user2.headers,
        ) as resp:
            assert resp.status == HTTPNotFound.status_code, await resp.text()

    @pytest.mark.parametrize("scope", ["project", "org", "cluster"])
    async def test_foreign_grant(
        self,
        buckets_api: BucketsApiEndpoints,
        client: aiohttp.ClientSession,
        regular_user: _User,
        regular_user_factory: UserFactory,
        make_bucket: BucketFactory,
        auth_client: AuthClient,
        admin_token: str,
        cluster_name: str,
        org_name: str,
        project_name: str,
        scope: str,
    ) -> None:
        bucket = await make_bucket("isolated", regular_user)
        caller = await regular_user_factory(org_name="", project_name="")
        cluster = "other-cluster" if scope == "cluster" else cluster_name
        org = "other-org" if scope == "org" else org_name
        project = "other-project" if scope == "project" else project_name
        await auth_client.grant_user_permissions(
            caller.name,
            [Permission(f"blob://{cluster}/{org}/{project}", "write")],
            admin_token,
        )
        url = buckets_api.bucket_url(bucket["id"])
        params = {"org_name": org_name, "project_name": project_name}
        for method, endpoint, body in [
            ("GET", url, None),
            ("GET", buckets_api.bucket_url("isolated"), None),
            ("POST", buckets_api.bucket_make_tmp_credentials_url(bucket["id"]), None),
            ("POST", buckets_api.bucket_sign_blob_url(bucket["id"]), {"key": "file"}),
            ("POST", buckets_api.credentials_url, {"bucket_ids": [bucket["id"]]}),
            ("PATCH", url, {"public": True}),
            ("DELETE", url, None),
        ]:
            async with client.request(
                method,
                endpoint,
                headers=caller.headers,
                params=params,
                json=body,
            ) as resp:
                assert resp.status == HTTPForbidden.status_code, await resp.text()
        async with client.get(
            buckets_api.buckets_url,
            headers=caller.headers,
            params=params,
        ) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            assert await resp.json() == []
        async with client.get(url, headers=regular_user.headers) as resp:
            assert resp.status == HTTPOk.status_code, await resp.text()
            assert (await resp.json())["public"] is False

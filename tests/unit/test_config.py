import base64
import json
from pathlib import Path
from typing import Any

import pytest
from apolo_kube_client import KubeClientAuthType, KubeConfig
from yarl import URL

from platform_buckets_api.config import (
    AWSProviderConfig,
    AzureProviderConfig,
    Config,
    EMCECSProviderConfig,
    GCPProviderConfig,
    MinioProviderConfig,
    OpenStackProviderConfig,
    PlatformAuthConfig,
    SeaweedFSProviderConfig,
    ServerConfig,
)
from platform_buckets_api.config_factory import EnvironConfigFactory

CA_DATA_PEM = "this-is-certificate-authority-public-key"
TOKEN = "this-is-token"


@pytest.fixture()
def cert_authority_path(tmp_path: Path) -> str:
    ca_path = tmp_path / "ca.crt"
    ca_path.write_text(CA_DATA_PEM)
    return str(ca_path)


@pytest.fixture()
def token_path(tmp_path: Path) -> str:
    token_path = tmp_path / "token"
    token_path.write_text(TOKEN)
    return str(token_path)


def test_create_default(cert_authority_path: str, token_path: str) -> None:
    environ: dict[str, Any] = {
        "NP_BUCKETS_API_PLATFORM_AUTH_URL": "-",
        "NP_BUCKETS_API_PLATFORM_AUTH_TOKEN": "",
        "NP_BUCKET_PROVIDER_TYPE": "aws",
        "NP_AWS_ACCESS_KEY_ID": "key-id",
        "NP_AWS_SECRET_ACCESS_KEY": "key-secret",
        "NP_AWS_REGION_NAME": "us-east-2",
        "NP_AWS_S3_ROLE_ARN": "role-arn-here",
        "NP_BUCKETS_API_K8S_API_URL": "https://localhost:8443",
    }
    config = EnvironConfigFactory(environ).create()
    assert config == Config(
        server=ServerConfig(host="0.0.0.0", port=8080),
        platform_auth=PlatformAuthConfig(url=None, token=""),
        kube=KubeConfig(
            endpoint_url="https://localhost:8443",
            auth_type=KubeClientAuthType.NONE,
        ),
        cluster_name="",
        bucket_provider=AWSProviderConfig(
            access_key_id="key-id",
            secret_access_key="key-secret",
            region_name="us-east-2",
            s3_role_arn="role-arn-here",
        ),
    )


@pytest.mark.parametrize(
    "admin_url",
    [
        "ftp://admin",
        "http:/admin",
        "http://platform admin",
        "http://admin:secret@platform-admin",
        "http://platform-admin?token=secret",
        "http://platform-admin#secret",
    ],
)
def test_reject_invalid_admin_url(admin_url: str) -> None:
    environ = {
        "NP_BUCKETS_API_PLATFORM_AUTH_URL": "http://platform-auth",
        "NP_BUCKETS_API_PLATFORM_AUTH_TOKEN": TOKEN,
        "NP_BUCKETS_API_PLATFORM_ADMIN_URL": admin_url,
    }
    with pytest.raises(ValueError, match="Platform Admin") as error:
        EnvironConfigFactory(environ).create()
    assert "secret" not in str(error.value)


@pytest.mark.parametrize(
    ("auth_url", "token"), [("-", TOKEN), ("http://platform-auth", "")]
)
def test_admin_requires_auth_and_service_token(auth_url: str, token: str) -> None:
    environ = {
        "NP_BUCKETS_API_PLATFORM_AUTH_URL": auth_url,
        "NP_BUCKETS_API_PLATFORM_AUTH_TOKEN": token,
        "NP_BUCKETS_API_PLATFORM_ADMIN_URL": "http://platform-admin/apis/admin/v1",
    }
    with pytest.raises(
        ValueError, match="requires a Platform Auth URL and service token"
    ):
        EnvironConfigFactory(environ).create()


def test_create_custom(cert_authority_path: str, token_path: str) -> None:
    environ: dict[str, Any] = {
        "NP_BUCKETS_API_HOST": "0.0.0.0",
        "NP_BUCKETS_API_PORT": 8080,
        "NP_BUCKETS_API_PLATFORM_AUTH_URL": "http://platformauthapi/api/v1",
        "NP_BUCKETS_API_PLATFORM_AUTH_TOKEN": "platform-auth-token",
        "NP_BUCKETS_API_PLATFORM_ADMIN_URL": "http://platform-admin:8080/apis/admin/v1",
        "NP_BUCKETS_API_ENABLE_DOCS": "true",
        "NP_BUCKETS_API_DISABLE_CREATION": "true",
        "NP_CLUSTER_NAME": "test-cluster",
        "NP_BUCKET_PROVIDER_TYPE": "aws",
        "NP_AWS_ACCESS_KEY_ID": "key-id",
        "NP_AWS_SECRET_ACCESS_KEY": "key-secret",
        "NP_AWS_REGION_NAME": "us-east-2",
        "NP_AWS_S3_ROLE_ARN": "role-arn-here",
        "NP_BUCKETS_API_K8S_API_URL": "https://localhost:8443",
        "NP_BUCKETS_API_K8S_AUTH_TYPE": "token",
        "NP_BUCKETS_API_K8S_CA_PATH": cert_authority_path,
        "NP_BUCKETS_API_K8S_TOKEN_PATH": token_path,
        "NP_BUCKETS_API_K8S_AUTH_CERT_PATH": "/cert_path",
        "NP_BUCKETS_API_K8S_AUTH_CERT_KEY_PATH": "/cert_key_path",
        "NP_BUCKETS_API_K8S_CLIENT_CONN_TIMEOUT": "111",
        "NP_BUCKETS_API_K8S_CLIENT_READ_TIMEOUT": "222",
        "NP_BUCKETS_API_K8S_CLIENT_WATCH_TIMEOUT": "555",
        "NP_BUCKETS_API_K8S_CLIENT_CONN_POOL_SIZE": "333",
    }
    config = EnvironConfigFactory(environ).create()
    assert config == Config(
        server=ServerConfig(host="0.0.0.0", port=8080),
        platform_auth=PlatformAuthConfig(
            url=URL("http://platformauthapi/api/v1"), token="platform-auth-token"
        ),
        kube=KubeConfig(
            endpoint_url="https://localhost:8443",
            cert_authority_data_pem=CA_DATA_PEM,
            auth_type=KubeClientAuthType.TOKEN,
            token=TOKEN,
            token_path=token_path,
            auth_cert_path="/cert_path",
            auth_cert_key_path="/cert_key_path",
            client_conn_timeout_s=111,
            client_read_timeout_s=222,
            client_watch_timeout_s=555,
            client_conn_pool_size=333,
        ),
        enable_docs=True,
        admin_url=URL("http://platform-admin:8080/apis/admin/v1"),
        disable_creation=True,
        cluster_name="test-cluster",
        bucket_provider=AWSProviderConfig(
            access_key_id="key-id",
            secret_access_key="key-secret",
            region_name="us-east-2",
            s3_role_arn="role-arn-here",
        ),
    )


def test_create_minio() -> None:
    environ: dict[str, Any] = {
        "NP_BUCKET_PROVIDER_TYPE": "minio",
        "NP_MINIO_ACCESS_KEY_ID": "key-id",
        "NP_MINIO_SECRET_ACCESS_KEY": "key-secret",
        "NP_MINIO_REGION_NAME": "us-east-1",
        "NP_MINIO_ENDPOINT_URL": "http://seaweedfs-s3.platform.svc.cluster.local:9000",
        "NP_MINIO_ENDPOINT_PUBLIC_URL": "http://seaweedfs-s3.platform.svc.cluster.local:9000",
    }
    config = EnvironConfigFactory(environ).create_bucket_provider()
    assert config == MinioProviderConfig(
        access_key_id="key-id",
        secret_access_key="key-secret",
        region_name="us-east-1",
        endpoint_url=URL("http://seaweedfs-s3.platform.svc.cluster.local:9000"),
        endpoint_public_url=URL("http://seaweedfs-s3.platform.svc.cluster.local:9000"),
    )


def test_create_seaweedfs() -> None:
    environ: dict[str, Any] = {
        "NP_BUCKET_PROVIDER_TYPE": "seaweedfs",
        "NP_SEAWEEDFS_ACCESS_KEY_ID": "key-id",
        "NP_SEAWEEDFS_SECRET_ACCESS_KEY": "key-secret",
        "NP_SEAWEEDFS_ENDPOINT_URL": (
            "http://seaweedfs-s3.platform.svc.cluster.local:9000"
        ),
        "NP_SEAWEEDFS_ENDPOINT_PUBLIC_URL": "https://s3.example.com",
    }
    config = EnvironConfigFactory(environ).create_bucket_provider()
    assert config == SeaweedFSProviderConfig(
        access_key_id="key-id",
        secret_access_key="key-secret",
        region_name="us-east-1",
        endpoint_url=URL("http://seaweedfs-s3.platform.svc.cluster.local:9000"),
        endpoint_public_url=URL("https://s3.example.com"),
    )


def test_create_azure() -> None:
    environ: dict[str, Any] = {
        "NP_BUCKET_PROVIDER_TYPE": "azure",
        "NP_AZURE_STORAGE_ACCOUNT_URL": "https://some.url.windows.com/",
        "NP_AZURE_STORAGE_CREDENTIAL": "secret",
    }
    config = EnvironConfigFactory(environ).create_bucket_provider()
    assert config == AzureProviderConfig(
        endpoint_url=URL("https://some.url.windows.com/"),
        credential="secret",
    )


def test_create_gcs() -> None:
    environ: dict[str, Any] = {
        "NP_BUCKET_PROVIDER_TYPE": "gcp",
        "NP_GCP_SERVICE_ACCOUNT_KEY_JSON_B64": base64.b64encode(
            json.dumps({"key": "value"}).encode()
        ).decode(),
    }
    config = EnvironConfigFactory(environ).create_bucket_provider()
    assert config == GCPProviderConfig(key_json={"key": "value"})


def test_create_emc_ecs() -> None:
    environ: dict[str, Any] = {
        "NP_BUCKET_PROVIDER_TYPE": "emc_ecs",
        "NP_EMC_ECS_ACCESS_KEY_ID": "key-id",
        "NP_EMC_ECS_SECRET_ACCESS_KEY": "key-secret",
        "NP_EMC_ECS_S3_ROLE_URN": "role-urn",
        "NP_EMC_ECS_S3_ENDPOINT_URL": "https://emc-ecs.s3",
        "NP_EMC_ECS_MANAGEMENT_ENDPOINT_URL": "https://emc-ecs.management",
    }
    config = EnvironConfigFactory(environ).create_bucket_provider()
    assert config == EMCECSProviderConfig(
        access_key_id="key-id",
        secret_access_key="key-secret",
        s3_role_urn="role-urn",
        s3_endpoint_url=URL("https://emc-ecs.s3"),
        management_endpoint_url=URL("https://emc-ecs.management"),
    )


def test_create_open_stack() -> None:
    environ: dict[str, Any] = {
        "NP_BUCKET_PROVIDER_TYPE": "open_stack",
        "NP_OS_ACCOUNT_ID": "key-id",
        "NP_OS_PASSWORD": "password",
        "NP_OS_ENDPOINT_URL": "https://os.management",
        "NP_OS_S3_ENDPOINT_URL": "https://os.s3",
        "NP_OS_REGION_NAME": "region",
    }
    config = EnvironConfigFactory(environ).create_bucket_provider()
    assert config == OpenStackProviderConfig(
        account_id="key-id",
        password="password",
        endpoint_url=URL("https://os.management"),
        s3_endpoint_url=URL("https://os.s3"),
        region_name="region",
    )


def test_create_events_group_is_cluster_scoped() -> None:
    environ = {
        "NP_PLATFORM_EVENTS_URL": "http://platform-events/apis/events",
        "NP_PLATFORM_EVENTS_TOKEN": "events-token",
    }
    config = EnvironConfigFactory(environ).create_events("apolo-main")
    assert config is not None
    assert config.name == "platform-buckets-apolo-main"


def test_create_events_requires_cluster_name() -> None:
    environ = {
        "NP_PLATFORM_EVENTS_URL": "http://platform-events/apis/events",
        "NP_PLATFORM_EVENTS_TOKEN": "events-token",
    }
    with pytest.raises(ValueError, match="NP_CLUSTER_NAME"):
        EnvironConfigFactory(environ).create_events("")


def test_create_events_disabled_without_url() -> None:
    assert EnvironConfigFactory({}).create_events("") is None

# Platform Buckets Api

## Local Development

1. Install minikube (https://github.com/kubernetes/minikube#installation);
2. Authenticate local docker:
```shell
aws ecr get-login-password --region us-east-1 | docker login --username AWS --password-stdin 771188043543.dkr.ecr.us-east-1.amazonaws.com
```
(If values are outdated, ask someone for recent on slack and then update this file)
3. Launch minikube:
```shell
make start_k8s
```
4. Make sure the kubectl tool uses the minikube k8s cluster:
```shell
minikube status
kubectl config use-context minikube
```
6. Apply minikube configuration and some k8s fixture services:
```shell
make apply_configuration_k8s
```
5. Create a new virtual environment with Python 3.8:
```shell
python -m venv venv
source venv/bin/activate
```
6. Install testing dependencies:
```shell
make setup
```
7. Install minio client (mc) to run tests. Refer to (https://docs.min.io/docs/minio-client-quickstart-guide.html)
8. Run the unit test suite:
```shell
make test_unit
```
9. Run the integration test suite:
```shell
make test_integration
```
10. Shutdown minikube:
```shell
minikube stop
```

## Permission backend

Buckets API uses Platform Auth for request authentication and permission evaluation by default.
Set the Helm value `platform.adminUrl` to the Platform Admin API base URL to move permission checks and listings to Admin.
For example, use `http://platform-admin:8080/apis/admin/v1` for the Admin service in the same namespace.
Without Helm, set `NP_BUCKETS_API_PLATFORM_ADMIN_URL`.
The existing service token must have permission to check and list user permissions in Admin.
Clear the Admin URL and redeploy Buckets API to restore Auth permission evaluation.

## How to release

Push new tag of form `vXX.XX.XX` where `XX.XX.XX` is semver version
(please just use the date, like 20.12.31 for 31 December 2020).
You can do this by using github "Create release" UI.

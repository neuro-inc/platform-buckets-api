# Permission backend

Buckets API uses Platform Auth for request authentication and permission evaluation by default.
Set the Helm value `platform.adminUrl` to the Platform Admin API base URL to move permission checks and listings to Admin.
For example, use `http://platform-admin:8080/apis/admin/v1` for the Admin service in the same namespace.
Without Helm, set `NP_BUCKETS_API_PLATFORM_ADMIN_URL`.
The existing service token must have permission to check and list user permissions in Admin.
Clear the Admin URL and redeploy Buckets API to restore Auth permission evaluation.

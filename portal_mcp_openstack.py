"""Optional OpenStack Portal adapter for the provider-neutral SSH session core."""
from portal_mcp_sessions import SessionProvider
import portal_ssh_transport as transport


def ssh_provider(portal) -> SessionProvider:
    """Bind the existing account credential and Portal grant route locally."""
    def request_grant(instance_id, credential, *, guest_public_key=None):
        if guest_public_key is None:
            return transport.grant(portal.base_url, instance_id, credential)
        return transport.grant(portal.base_url, instance_id, credential, guest_public_key=guest_public_key)
    return SessionProvider(portal.base_url, portal._token, request_grant)

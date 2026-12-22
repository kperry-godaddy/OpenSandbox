# Copyright 2026 The OpenSandbox Authors
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#     http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.


"""Lifecycle admission and private delivery for a single-operator Docker identity."""

from __future__ import annotations

import json
import os
import stat
from datetime import datetime

from fastapi import HTTPException

from opensandbox_server.api.schema import CreateSandboxRequest
from opensandbox_server.config import AgentIdentityConfig, AppConfig, EGRESS_MODE_DNS_NFT
from opensandbox_server.services.constants import EGRESS_ENV_PREFIX, SandboxErrorCodes

AGENT_IDENTITY_KEY = "agent.identity"
_MAX_PROFILE_BYTES = 64 * 1024


def authorize_identity(
    request: CreateSandboxRequest, config: AppConfig
) -> AgentIdentityConfig | None:
    extensions = request.extensions or {}
    if AGENT_IDENTITY_KEY not in extensions:
        return None
    egress = config.egress
    if (
        not (config.server.api_key or "").strip()
        or config.tenants is not None
        or not egress
        or not egress.agent_identity
        or extensions[AGENT_IDENTITY_KEY] != egress.agent_identity.name
    ):
        raise HTTPException(
            403,
            detail={
                "code": "SANDBOX::IDENTITY_DENIED",
                "message": "Agent identity is not authorized.",
            },
        )

    policy = request.network_policy
    if (
        config.runtime.type != "docker"
        or config.docker.network_mode != "bridge"
        or not request.image
        or request.snapshot_id
        or request.template_id
        or request.volumes
        or not request.timeout
        or egress.mode != EGRESS_MODE_DNS_NFT
        or not request.credential_proxy
        or not request.credential_proxy.enabled
        or any(name.startswith(EGRESS_ENV_PREFIX) for name in request.env or {})
        or not policy
        or policy.default_action != "deny"
        or not any(
            rule.action == "allow" and rule.target == egress.agent_identity.host
            for rule in policy.egress
        )
    ):
        raise HTTPException(
            400,
            detail={
                "code": SandboxErrorCodes.INVALID_PARAMETER,
                "message": "Agent identity requires a timed Docker bridge image, credentialProxy, "
                "and default-deny dns+nft with an explicit destination. Volumes and egress overrides are unsupported.",
            },
        )
    return egress.agent_identity


def build_identity_grant(
    request: CreateSandboxRequest,
    config: AppConfig,
    sandbox_id: str,
    expires_at: datetime | None,
) -> bytes | None:
    identity = authorize_identity(request, config)
    if identity is None:
        return None

    try:
        with identity.profile_file.open("rb") as profile_file:
            mode = os.fstat(profile_file.fileno()).st_mode
            if not stat.S_ISREG(mode) or mode & 0o077:
                raise ValueError
            payload = profile_file.read(_MAX_PROFILE_BYTES + 1)
        if len(payload) > _MAX_PROFILE_BYTES:
            raise ValueError
        profile = json.loads(payload)
        if not isinstance(profile, dict) or profile.get("name") != identity.name or not expires_at:
            raise ValueError
    except (OSError, ValueError):
        raise HTTPException(
            503,
            detail={
                "code": "SANDBOX::IDENTITY_UNAVAILABLE",
                "message": "Agent identity profile is unavailable.",
            },
        ) from None

    return json.dumps(
        {
            "sandboxId": sandbox_id,
            "expiresAt": int(expires_at.timestamp()),
            "identity": {**profile, "host": identity.host, "path": identity.path},
        }
    ).encode()


def verify_identity_binding(state: object, identity: AgentIdentityConfig) -> None:
    """An older sidecar can report healthy while ignoring the private grant."""
    bindings = state.get("bindings") if isinstance(state, dict) else None
    if isinstance(bindings, list) and len(bindings) == 1:
        binding = bindings[0]
        if (
            isinstance(binding, dict)
            and binding.get("name") == "agent-identity"
            and binding.get("auth") == {"credential": "agent-identity", "bodyDigest": "sha256"}
            and binding.get("match")
            == {
                "schemes": ["https"],
                "hosts": [identity.host],
                "methods": ["POST"],
                "paths": [identity.path],
            }
        ):
            return
    raise HTTPException(
        503,
        detail={
            "code": "SANDBOX::IDENTITY_UNAVAILABLE",
            "message": "Egress did not activate the agent identity.",
        },
    )

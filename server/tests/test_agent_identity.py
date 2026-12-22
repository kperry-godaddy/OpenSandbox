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


from datetime import datetime, timezone
import io
import json
from pathlib import Path
import tarfile
from unittest.mock import MagicMock, patch
from urllib.error import URLError

from fastapi import HTTPException
import pytest

from opensandbox_server.api.schema import CreateSandboxRequest
from opensandbox_server.config import AppConfig, TenantsConfig
from opensandbox_server.services.agent_identity import (
    authorize_identity,
    build_identity_grant,
    verify_identity_binding,
)
from opensandbox_server.services.constants import EGRESS_SIGNING_KEY_MOUNT_PATH
from opensandbox_server.services.docker import DockerSandboxService
from opensandbox_server.services.egress_signing import (
    build_docker_signing_key_archive,
    generate_sidecar_signing_material,
)

NAME = "ans://v1.0.0.catalog.example.test"
HOST = "quotes.example.test"
ROUTE = "/v1/quotes"


def control_plane(tmp_path: Path) -> AppConfig:
    return AppConfig.model_validate(
        {
            "runtime": {"type": "docker", "execd_image": "execd"},
            "server": {"api_key": "test-operator"},
            "docker": {"network_mode": "bridge"},
            "egress": {
                "mode": "dns+nft",
                "image": "egress",
                "agent_identity": {
                    "name": NAME,
                    "profile_file": tmp_path / "ans.json",
                    "host": HOST,
                    "path": ROUTE,
                },
            },
        }
    )


def launch(**changes) -> CreateSandboxRequest:
    return CreateSandboxRequest.model_validate(
        {
            "image": {"uri": "python:3.12-alpine"},
            "resourceLimits": {},
            "entrypoint": ["python"],
            "extensions": {"agent.identity": NAME},
            "timeout": 120,
            "credentialProxy": {"enabled": True},
            "networkPolicy": {
                "defaultAction": "deny",
                "egress": [{"action": "allow", "target": HOST}],
            },
            **changes,
        }
    )


@pytest.mark.parametrize(
    ("changes", "status"),
    [
        ({"extensions": {"agent.identity": "ans://v1.0.0.other.example.test"}}, 403),
        ({"extensions": {"agent.identity": ""}}, 403),
        ({"credentialProxy": None}, 400),
        ({"networkPolicy": None, "credentialProxy": None}, 400),
        ({"networkPolicy": {"defaultAction": "allow"}}, 400),
        ({"networkPolicy": {"defaultAction": "deny"}}, 400),
        ({"timeout": None}, 400),
        ({"env": {"OPENSANDBOX_EGRESS_MITMPROXY_SSL_INSECURE": "true"}}, 400),
    ],
)
def test_identity_request_limits(tmp_path, changes, status):
    with pytest.raises(HTTPException) as exc:
        authorize_identity(launch(**changes), control_plane(tmp_path))
    assert exc.value.status_code == status


@pytest.mark.parametrize(
    "case", ["unconfigured", "unauthenticated", "kubernetes", "snapshot", "host", "forward"]
)
def test_scope_rejects_unsupported_deployments(tmp_path, case):
    req, cfg = launch(), control_plane(tmp_path)
    assert cfg.egress
    if case == "unconfigured":
        cfg.egress.agent_identity = None
    if case == "unauthenticated":
        cfg.server.api_key = None
    if case == "kubernetes":
        cfg.runtime.type = "kubernetes"
    if case == "snapshot":
        req.snapshot_id = "old"
    if case == "host":
        cfg.docker.network_mode = "host"
    if case == "forward":
        cfg.egress.mode = "forward"
    with pytest.raises(HTTPException):
        authorize_identity(req, cfg)


@pytest.mark.parametrize(
    "contents,mode",
    [
        (None, 0o600),
        ("[]", 0o600),
        ("{", 0o600),
        ("{}", 0o600),
        (json.dumps({"name": NAME}), 0o644),
        ("x" * 65537, 0o600),
    ],
)
def test_bad_profile_never_echoes_material(tmp_path, contents, mode):
    cfg = control_plane(tmp_path)
    if contents is not None:
        profile = tmp_path / "ans.json"
        profile.write_text(contents)
        profile.chmod(mode)
    with pytest.raises(HTTPException) as exc:
        build_identity_grant(launch(), cfg, "sandbox-a", datetime.now(timezone.utc))
    assert exc.value.status_code == 503
    assert str(tmp_path) not in str(exc.value.detail)


def test_tenant_cannot_select_operator_identity(tmp_path):
    config = control_plane(tmp_path)
    config.tenants = TenantsConfig()
    with pytest.raises(HTTPException) as exc:
        authorize_identity(launch(), config)
    assert exc.value.status_code == 403


def test_unknown_identity_rejected_before_provisioning(client, auth_headers, tmp_path):
    body = launch(extensions={"agent.identity": "ans://v1.0.0.other.test"}).model_dump(
        by_alias=True, exclude_none=True
    )
    with (
        patch("opensandbox_server.api.lifecycle.get_config", return_value=control_plane(tmp_path)),
        patch("opensandbox_server.api.lifecycle.sandbox_service") as service,
    ):
        response = client.post("/v1/sandboxes", json=body, headers=auth_headers)
    assert response.status_code == 403
    assert response.json()["code"] == "SANDBOX::IDENTITY_DENIED"
    service.create_sandbox.assert_not_called()


@pytest.mark.asyncio
@pytest.mark.parametrize("case", ["active", "no-binding", "no-vault", "bad-json"])
async def test_provision_checks_private_binding_before_guest_start(tmp_path, case):
    profile = tmp_path / "ans.json"
    profile.write_text(json.dumps({"name": NAME, "privateKey": "synthetic-key"}))
    profile.chmod(0o600)
    docker = MagicMock()
    docker.containers.list.return_value = []
    docker.api.create_host_config.side_effect = lambda **kwargs: kwargs
    docker.api.create_container.side_effect = [{"Id": "sidecar-id"}, {"Id": "main-id"}]
    sidecar = MagicMock(id="sidecar-id")
    docker.containers.get.side_effect = [sidecar, MagicMock(id="main-id")]
    with patch(
        "opensandbox_server.services.docker.docker_service.docker.from_env", return_value=docker
    ):
        service = DockerSandboxService(config=control_plane(tmp_path))
    binding = {
        "name": "agent-identity",
        "match": {"schemes": ["https"], "hosts": [HOST], "methods": ["POST"], "paths": [ROUTE]},
        "auth": {"credential": "agent-identity", "bodyDigest": "sha256"},
    }
    payload = json.dumps({"bindings": [binding] if case == "active" else []}).encode()
    with (
        patch(
            "opensandbox_server.services.docker.docker_service.allocate_port_bindings",
            return_value={str(port): ("127.0.0.1", port) for port in (44772, 8080, 18080)},
        ),
        patch.object(service, "_ensure_image_available"),
        patch.object(service, "_prepare_sandbox_runtime"),
        patch.object(service, "_wait_for_egress_sidecar_ready"),
        patch("opensandbox_server.services.docker.networking._NO_PROXY_OPENER.open") as probe,
    ):
        if case == "no-vault":
            probe.side_effect = URLError("not supported")
        else:
            probe.return_value = io.BytesIO(b"{" if case == "bad-json" else payload)
        if case == "active":
            await service.create_sandbox(launch())
            assert docker.api.create_container.call_count == 2
            sidecar.remove.assert_not_called()
        else:
            with pytest.raises(HTTPException) as exc:
                await service.create_sandbox(launch())
            assert exc.value.status_code == 503
            assert docker.api.create_container.call_count == 1
            sidecar.remove.assert_called_once_with(force=True)
    assert "synthetic-key" not in str(docker.api.create_container.call_args_list)
    assert b"synthetic-key" in sidecar.put_archive.call_args.kwargs["data"]
    assert probe.call_args.args[0].full_url.endswith(":18080/credential-vault")


@pytest.mark.parametrize(
    "state", [None, {}, {"bindings": [None]}, {"bindings": [{}]}, {"bindings": [{}, {}]}]
)
def test_unknown_or_incomplete_sidecar_state(tmp_path, state):
    cfg = control_plane(tmp_path)
    assert cfg.egress and cfg.egress.agent_identity
    with pytest.raises(HTTPException) as exc:
        verify_identity_binding(state, cfg.egress.agent_identity)
    assert exc.value.status_code == 503


def test_only_private_egress_archive_receives_grant(tmp_path):
    config = control_plane(tmp_path)
    assert build_identity_grant(launch(extensions={}), config, "plain", None) is None
    filename = tmp_path / "ans.json"
    evidence = {"name": NAME, "privateKey": "synthetic", "agentId": "agent-1"}
    filename.write_text(json.dumps(evidence))
    filename.chmod(0o600)
    expiry = datetime(2030, 1, 1, tzinfo=timezone.utc)
    payload = build_identity_grant(launch(), config, "sandbox-a", expiry)
    assert payload
    assert json.loads(payload) == {
        "sandboxId": "sandbox-a",
        "expiresAt": int(expiry.timestamp()),
        "identity": {**evidence, "host": HOST, "path": ROUTE},
    }
    material = generate_sidecar_signing_material("sandbox-a", scope="docker")
    archive = build_docker_signing_key_archive(
        material.private_pem, kid=material.kid, agent_identity=payload
    )
    with tarfile.open(fileobj=io.BytesIO(archive)) as tar:
        info = tar.getmember(EGRESS_SIGNING_KEY_MOUNT_PATH.lstrip("/") + "/agent-identity.json")
        assert (info.uid, info.mode) == (0, 0o400)
        stream = tar.extractfile(info)
        assert stream and stream.read() == payload


@pytest.mark.parametrize(
    "case", ["ok", "missing", "wrong-host", "no-digest", "wrong-credential", "wrong-route"]
)
def test_verify_native_binding(case, tmp_path):
    cfg = control_plane(tmp_path)
    assert cfg.egress and cfg.egress.agent_identity
    match = {
        "hosts": ["other.test" if case == "wrong-host" else HOST],
        "schemes": ["https"],
        "methods": ["POST"],
        "paths": ["/other" if case == "wrong-route" else ROUTE],
    }
    binding = {
        "name": "agent-identity",
        "auth": {
            "credential": "wrong" if case == "wrong-credential" else "agent-identity",
            "bodyDigest": "" if case == "no-digest" else "sha256",
        },
        "match": match,
    }
    state = {"bindings": [] if case == "missing" else [binding]}
    if case == "ok":
        verify_identity_binding(state, cfg.egress.agent_identity)
    else:
        with pytest.raises(HTTPException):
            verify_identity_binding(state, cfg.egress.agent_identity)

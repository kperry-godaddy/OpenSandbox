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


"""Run with server/.venv/bin/python components/egress/scripts/ans_demo.py."""

from contextlib import contextmanager, ExitStack
import io
import json
import os
from pathlib import Path
import secrets
import shutil
import socket
import subprocess
import tarfile
from tempfile import TemporaryDirectory
import threading
import time

import docker
import httpx
import uvicorn

EGRESS = Path(__file__).resolve().parents[1]
BASE = "opensandbox/egress:release-1.3.1"
EXECD = "opensandbox/execd:release-1.3.1"
GUEST = "python:3.12-alpine"
AGENT = "ans://v1.0.0.catalog.example.test"
HOST = "quotes.example.test"
ROUTE = "/v1/quotes"
SANDBOXES = "/v1/sandboxes"

# Both callers run this identical program using the stock Python HTTPS client.
CALL = """
import http.client, json, os, sys
if os.getuid() != 65534 or os.path.exists('/run/opensandbox/egress-signing'):
    raise RuntimeError('Private grant present in workload')
c = http.client.HTTPSConnection('quotes.example.test', timeout=8)
c.request('POST', sys.argv[1], b'{"sku":"123"}', {'Content-Type': 'application/json'})
r = c.getresponse()
print(json.dumps({'status': r.status, 'result': json.load(r) if r.status == 200 else None}))
"""


def prepare(client, work):
    arch = client.images.get(GUEST).attrs["Architecture"]
    build = work / "build"
    build.mkdir()
    env = dict(os.environ, GOOS="linux", GOARCH=arch, CGO_ENABLED="0", GOWORK="off")
    subprocess.run(
        ["go", "build", "-o", build / "egress", "."], cwd=EGRESS, env=env, check=True
    )
    subprocess.run(
        ["go", "test", "-c", "-o", work / "origin", "./pkg/credentialvault"],
        cwd=EGRESS,
        env=env,
        check=True,
    )
    subprocess.run(
        [
            "go",
            "test",
            "-count=1",
            "-run",
            "^TestANSDemoSetup$",
            "./pkg/credentialvault",
        ],
        cwd=EGRESS,
        env=dict(os.environ, ANS_DEMO_SETUP=str(work), GOWORK="off"),
        check=True,
    )
    shutil.copytree(
        EGRESS / "mitmscripts",
        build / "mitmscripts",
        ignore=shutil.ignore_patterns("__pycache__"),
    )
    shutil.copyfile(work / "origin.pem", build / "ca.pem")
    (build / "ca.pem").chmod(0o644)
    receiver = client.containers.create(
        GUEST,
        ["/tmp/origin", "-test.run=^TestANSDemoOrigin$", "-test.timeout=12m"],
        network_mode="bridge",
        environment={"ANS_DEMO_ORIGIN": "1"},
    )
    try:
        archive = io.BytesIO()
        with tarfile.open(fileobj=archive, mode="w") as tar:
            for name in ("origin", "origin.pem", "origin.key", "log.pub"):
                tar.add(work / name, arcname=name)
        receiver.put_archive("/tmp", archive.getvalue())
        receiver.start()
        receiver.reload()
        address = receiver.attrs["NetworkSettings"]["Networks"]["bridge"]["IPAddress"]
        if not address:
            raise RuntimeError("Missing receiver address")
        (build / "Dockerfile").write_text(f"""FROM {BASE}
COPY egress /opt/opensandbox-egress/egress
COPY mitmscripts/ /var/egress/mitmscripts/
COPY ca.pem /var/egress/ans-demo-ca.pem
ENV OPENSANDBOX_EGRESS_DNS_UPSTREAM={address}
ENV OPENSANDBOX_EGRESS_DNS_UPSTREAM_PROBE={HOST}
ENV OPENSANDBOX_EGRESS_MITMPROXY_UPSTREAM_EXTRA_CA=/var/egress/ans-demo-ca.pem
""")
        tag = "opensandbox-ans-demo:" + secrets.token_hex(6)
        client.images.build(path=str(build), tag=tag, rm=True)
        return receiver, tag
    except BaseException:
        receiver.remove(force=True, v=True)
        raise


@contextmanager
def control_plane(work, image):
    api_key = secrets.token_urlsafe(32)
    config = work / "sandbox.toml"
    config.write_text(f"""[server]
host = "127.0.0.1"
[store]
path = "{work}/server.db"
[log]
level = "WARNING"
[runtime]
type = "docker"
execd_image = "{EXECD}"
[docker]
network_mode = "bridge"
publish_host = "127.0.0.1"
[egress]
mode = "dns+nft"
image = "{image}"
[egress.agent_identity]
name = "{AGENT}"
profile_file = "{work}/identity.json"
host = "{HOST}"
path = "{ROUTE}"
""")
    os.environ["SANDBOX_CONFIG_PATH"] = str(config)
    os.environ["OPENSANDBOX_SERVER_API_KEY"] = api_key
    from opensandbox_server.main import app

    server = uvicorn.Server(
        uvicorn.Config(app, log_config=None, access_log=False, log_level="warning")
    )
    with socket.socket() as listener:
        listener.bind(("127.0.0.1", 0))
        port = listener.getsockname()[1]
        thread = threading.Thread(
            target=server.run, kwargs={"sockets": [listener]}, daemon=True
        )
        thread.start()
        try:
            for _ in range(200):
                if server.started:
                    break
                if not thread.is_alive():
                    raise RuntimeError("OpenSandbox startup failed")
                time.sleep(0.1)
            else:
                raise TimeoutError("OpenSandbox did not become ready")
            with httpx.Client(
                base_url=f"http://127.0.0.1:{port}",
                timeout=90,
                trust_env=False,
                headers={"OPEN-SANDBOX-API-KEY": api_key},
            ) as api:
                yield api
        finally:
            server.should_exit = True
            thread.join(timeout=10)


def create(api, cleanup, name=None, *, denied=False):
    request = {
        "image": {"uri": GUEST},
        "entrypoint": ["tail", "-f", "/dev/null"],
        "resourceLimits": {"cpu": "500m", "memory": "256Mi"},
        "timeout": 180,
        "credentialProxy": {"enabled": True},
        "networkPolicy": {
            "defaultAction": "deny",
            "egress": [{"action": "allow", "target": HOST}],
        },
    }
    if name:
        request["extensions"] = {"agent.identity": name}
    response = api.post(SANDBOXES, json=request)
    if denied and response.status_code == 403:
        print("DENIED   403   Unapproved ANS name refused at sandbox creation")
        return
    if not response.is_success:
        raise RuntimeError(
            f"Create returned {response.status_code}: {response.text[:320]}"
        )
    sandbox_id = response.json()["id"]
    root = f"{SANDBOXES}/{sandbox_id}"
    cleanup.callback(lambda: api.delete(root).raise_for_status())
    if denied:
        raise RuntimeError("Unexpected admission for unknown name")
    print(f"CREATED        {sandbox_id}   {name or 'No agent identity'}")
    for _ in range(100):
        state = api.get(root).raise_for_status().json()["status"]
        if state["state"] == "Running":
            return root
        if state["state"] == "Failed":
            raise RuntimeError(f"Provisioning failed: {state}")
        time.sleep(0.4)
    raise TimeoutError("Sandbox did not become ready")


def quote(api, root, route, expected, label):
    endpoint = api.get(f"{root}/endpoints/44772").raise_for_status().json()
    with httpx.Client(
        base_url="http://" + endpoint["endpoint"],
        headers=endpoint.get("headers") or {},
        timeout=15,
        trust_env=False,
    ) as execd:
        # Running precedes execd readiness while the proxy CA stabilizes.
        for _ in range(90):
            try:
                if execd.get("/ping").is_success:
                    break
            except httpx.TransportError:
                pass
            time.sleep(0.5)
        else:
            raise TimeoutError("execd did not become ready")
        response = execd.post(
            "/command",
            json={
                "argv": ["python", "-c", CALL, route],
                "timeout": 12000,
                "uid": 65534,
                "gid": 65534,
            },
        )
        response.raise_for_status()
    events = [json.loads(line) for line in response.text.splitlines() if line.strip()]
    stdout = "".join(
        event.get("text", "") for event in events if event["type"] == "stdout"
    )
    if not stdout:
        raise RuntimeError("Guest request failed: " + str(events)[-1000:])
    answer = json.loads(stdout)
    if answer["status"] != expected:
        raise RuntimeError(f"{label} returned {answer['status']}, expected {expected}")
    if expected == 200:
        result = answer["result"]
        if result["agent"] != AGENT or result["price"] != "19.95":
            raise RuntimeError("Unexpected verified principal or price")
        print(
            f"VERIFIED 200   {result['agent']}   {result['registration']}   USD {result['price']}"
        )
    else:
        print(f"DENIED   {expected}   {label}")


def check_isolation(api, client, agent, work):
    vault = f"{agent}/credential-vault"
    state = api.get(vault).raise_for_status().json()
    key = json.loads((work / "identity.json").read_text())["privateKey"]
    sandbox_id = agent.rsplit("/", 1)[1]
    guest = client.containers.get(f"sandbox-{sandbox_id}")
    sidecar = client.containers.get(f"sandbox-egress-{sandbox_id}")
    if key in json.dumps([guest.attrs, sidecar.attrs, state]):
        raise RuntimeError("Private key exposed in Docker metadata or vault state")
    if sidecar.exec_run(
        ["test", "!", "-e", "/run/opensandbox/egress-signing/agent-identity.json"]
    ).exit_code:
        raise RuntimeError("Egress retained the bootstrap file")
    print(
        "CHECKED        No signing key in container metadata or vault output. Bootstrap file removed."
    )
    return vault


def run(client, work):
    receiver, image = prepare(client, work)
    try:
        with control_plane(work, image) as api, ExitStack() as cleanup:
            create(api, cleanup, "ans://v1.0.0.other.example.test", denied=True)
            agent = create(api, cleanup, AGENT)
            plain = create(api, cleanup)
            print(
                f"REQUEST        POST https://{HOST}{ROUTE}   Same client, image and body"
            )
            quote(api, agent, ROUTE, 200, "Authorized quote")
            vault = check_isolation(api, client, agent, work)
            quote(api, agent, "/v1/orders", 401, "Unapproved route")
            quote(api, plain, ROUTE, 401, "No agent identity")
            api.delete(vault).raise_for_status()
            quote(api, agent, ROUTE, 401, "Original sandbox after identity withdrawal")
    finally:
        receiver.remove(force=True, v=True)
        client.images.remove(image)
    print("PASS           Demo sandboxes, receiver and temporary image removed")


def main():
    if not os.getenv("DOCKER_HOST"):
        os.environ["DOCKER_HOST"] = subprocess.check_output(
            ["docker", "context", "inspect", "--format", "{{.Endpoints.docker.Host}}"],
            text=True,
        ).strip()
    if not os.environ["DOCKER_HOST"].startswith("unix://"):
        raise RuntimeError("Use an isolated local Docker daemon")
    with TemporaryDirectory(prefix="opensandbox-ans-") as tmp:
        client = docker.from_env()
        try:
            if client.containers.list(all=True, filters={"label": "opensandbox.io/id"}):
                raise RuntimeError(
                    "Use an isolated Docker daemon with no existing OpenSandbox workloads"
                )
            for image in (BASE, EXECD, GUEST):
                try:
                    client.images.get(image)
                except docker.errors.ImageNotFound:
                    client.images.pull(image)
            print(
                "Building native egress and a temporary ANS verifier on the local Docker bridge...",
                flush=True,
            )
            run(client, Path(tmp))
        finally:
            client.close()


if __name__ == "__main__":
    main()

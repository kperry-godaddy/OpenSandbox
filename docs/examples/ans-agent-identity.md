---
title: Verify an agent on an outbound HTTPS request
description: Run two Docker sandboxes with the same Python client and see an API accept an ANS proof, reject unsigned requests and respond to withdrawal.
---

# Verify an agent on an outbound HTTPS request

Two sandboxes run the same Python program. Both ask a quotes API for the price of the same item. Only the catalog agent gets a price. Withdraw its grant and repeat the call from the still-running sandbox. The API now returns `401`.

This fork demonstrates [OpenSandbox issue #4034](https://github.com/opensandbox-group/OpenSandbox/issues/4034) with Agent Name Service (ANS). The lifecycle server and egress sidecar run the integration directly. The demo generates temporary keys, a local test registration and a test log. You need no ANS account or external resolver.

## Prerequisites

- Use an isolated development VM with a local Docker Engine, a Unix socket and Linux containers. The sidecar uses transparent TLS interception and requires Docker bridge networking with nftables support. The runner stops if it finds containers labeled `opensandbox.io/id`.
- Install Git, the Docker CLI, [uv](https://docs.astral.sh/uv/) and Go 1.26.11. Check `DOCKER_HOST` and your Docker context before running. The runner uses `DOCKER_HOST` when set.
- Allow the first run to download locked dependencies and the public images `opensandbox/egress:release-1.3.1`, `opensandbox/execd:release-1.3.1` and `python:3.12-alpine`.

## Run the demo

```sh
git clone --single-branch --branch demo/ans-sandbox-identity https://github.com/kperry-godaddy/OpenSandbox.git opensandbox-ans-demo
cd opensandbox-ans-demo
uv sync --directory server --frozen --all-groups
GOTOOLCHAIN=go1.26.11 server/.venv/bin/python -u components/egress/scripts/ans_demo.py
```

The runner builds the modified egress binary, starts the lifecycle API on loopback and places a test HTTPS service on the Docker bridge. It creates both sandboxes, sends the requests through `execd`, withdraws the grant and repeats the request. It removes the sandboxes, service and temporary image on exit. The three base images can stay cached.

## Read the results

| Operation | HTTP result | Who made the decision? |
| --- | --- | --- |
| Request an unapproved agent name | `403` | The lifecycle server refuses creation. |
| A sends `POST /v1/quotes` | `200` · USD 19.95 | The service verifies the catalog agent and the request body. |
| A sends `POST /v1/orders` | `401` | The service rejects a request outside the signed route. |
| B sends the same quote request | `401` | B has no grant. The service requires a proof. |
| Delete A's grant and repeat the quote | `401` | A is still running. The service no longer receives a proof. |

Look for `CHECKED` after the successful quote. The runner checks that the private key is absent from container metadata and the vault response and that egress removed its bootstrap file. `PASS` follows cleanup. A different HTTP result or a failed check stops the run with a nonzero exit.

## What changes between the two sandboxes?

Only A requests an identity at creation. B omits this experimental extension. Run the server and egress code from this branch together. Older servers may silently ignore the extension. This server checks the active binding before it starts the workload.

```json
{
  "extensions": {
    "agent.identity": "ans://v1.0.0.catalog.example.test"
  }
}
```

The operator fixes the destination and signing policy. Both clients send ordinary HTTPS requests to `quotes.example.test` with the body `{"sku":"123"}`. For the permitted POST, egress adds a fresh proof, a receipt and a signed status token. The receiving API verifies the agent and request before returning the price. It accepts only the exact request URI `/v1/quotes` because the ANS proof excludes the query string. The client has no signing key or ANS library.

The demo uses the whole vault for this grant. Deleting it stops future signing. Unsigned traffic can still reach the API, so the receiver must verify every protected call.

## Scope

Use a dedicated test environment. This is a single-operator Docker prototype. Anyone with the operator API key can request the configured identity. Both the server and the sidecar handle a dedicated test key. Any process able to use the authorized route can exercise the grant.

The receiver uses [ans-sdk-go v0.2.0](https://github.com/agentnameservice/ans-sdk-go/tree/v0.2.0) with a dedicated URI-bound ANS-6 Method B revision 1 fixture. The demo exercises local verification only. Public registration, live status refresh, shared tenants and Kubernetes are outside its scope.

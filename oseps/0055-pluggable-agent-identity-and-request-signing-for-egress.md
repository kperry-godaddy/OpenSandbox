---
title: Pluggable Agent Identity and Request Signing for Egress
authors:
  - "@kperry-godaddy"
creation-date: 2026-12-21
last-updated: 2026-12-21
status: draft
---

# OSEP-0055: Pluggable Agent Identity and Request Signing for Egress

<!-- toc -->
- [Summary](#summary)
- [Motivation](#motivation)
  - [Goals](#goals)
  - [Non-Goals](#non-goals)
- [Requirements](#requirements)
- [Proposal](#proposal)
  - [Notes/Constraints/Caveats](#notesconstraintscaveats)
  - [Risks and Mitigations](#risks-and-mitigations)
- [Design Details](#design-details)
  - [Admission and activation](#admission-and-activation)
  - [Identity providers and request signers](#identity-providers-and-request-signers)
  - [Request processing](#request-processing)
  - [Lifetime and withdrawal](#lifetime-and-withdrawal)
  - [Prototype evidence and limits](#prototype-evidence-and-limits)
- [Test Plan](#test-plan)
- [Drawbacks](#drawbacks)
- [Alternatives](#alternatives)
- [Infrastructure Needed](#infrastructure-needed)
- [Upgrade & Migration Strategy](#upgrade--migration-strategy)
  - [Questions for maintainers](#questions-for-maintainers)
<!-- /toc -->

## Summary

Let an operator authorize a sandbox to act for an agent on one outbound HTTPS operation. OpenSandbox would own the grant and its lifetime. Once the grant API is in place, operators could switch between compatible identity providers and request signers without changing the API, the workload or the vault's policy checks.

[Issue #4034](https://github.com/opensandbox-group/OpenSandbox/issues/4034) includes a [working Docker example using Agent Name Service (ANS)](https://github.com/kperry-godaddy/OpenSandbox/blob/ef3fab90b144b6a7de1360bb163b7c203e672fa1/docs/examples/ans-agent-identity.md). It demonstrates the lifecycle and verification flow. This proposal extracts the parts that other identities and signers could reuse.

## Motivation

A quotes API allows a catalog agent to request prices. The agent runs in many short-lived sandboxes. The service wants to verify the agent and the exact request. The operator wants to withdraw one sandbox's authority while other sandboxes continue working. A second deployment may trust its own service identities and require a different signature format for the same operation.

[Credential Vault](0012-credential-vault.md) already matches requests and injects credentials. [Credential exchange](0025-credential-vault-provider-spi.md) can delegate signing to an external resolver today. The [lifecycle schema](../specs/sandbox-lifecycle.yml) also supports a request body digest. The additional capability is to bind the authority to sandbox creation, confirm it before starting the guest and withdraw it through the same lifecycle. An in-process signer would let operators do that without running a separate resolver service.

[Issue #2621](https://github.com/opensandbox-group/OpenSandbox/issues/2621) and [proposed OSEP-0051](https://github.com/opensandbox-group/OpenSandbox/pull/3954) identify the calling sandbox. A partner API may instead authorize a registered agent across deployments. These identities have different lifetimes. This proposal leaves the sandbox token claims unchanged.

### Goals

- Allow independent implementations of identity acquisition and request signing with one shared enforcement path.
- Authorize an authenticated caller for an operator-defined profile, one sandbox incarnation, an exact operation and a deadline.
- Keep signing authority outside the guest. Support ordinary HTTPS clients and receiver-side verification.
- Preserve existing sandbox, vault and external resolver behavior when no profile is requested.

### Non-Goals

- Registering agents, requiring one identity system, loading third-party code at runtime or creating a general secret store.
- Attesting to a specific process, proving human intent, verifying a destination's agent registration or changing ordinary TLS server verification.
- Supporting pooled sandboxes, snapshots, shared tenants or Kubernetes in the first implementation.

## Requirements

| ID | Required behavior |
| --- | --- |
| R1 | Only an authorized caller can request a profile. A name, label or client-supplied annotation grants no authority by itself. |
| R2 | The operator selects the identity provider, expected principal, signer, permitted headers, route and maximum lifetime. Current egress policy can only narrow the grant. |
| R3 | Require authenticated confirmation of the intended binding before guest start. Reject unsupported combinations and clean up failed provisioning. |
| R4 | Reject matched requests on invalid evidence, header conflicts, unsupported bodies or signing errors. Never retry with another signer or forward a matched request unsigned on error. |
| R5 | Keep private keys and reusable grants out of the guest, public API, logs, traces and container metadata. |
| R6 | Withdrawal, expiry and teardown prevent future use. Renewal, restart, resume and sandbox ID reuse cannot restore a grant implicitly. |
| R7 | Require receiver-side proof verification, replay protection and authorization. Unsigned traffic may reach the service when no binding matches. |
| R8 | A new compatible provider or signer can reuse the public request, lifecycle logic, request matching, redaction and withdrawal tests unchanged. |

## Proposal

The caller requests an operator-defined profile such as `catalog-quotes`. The profile connects one approved principal to a compatible signer. Egress activates this pair once for the grant, then signs each permitted request separately.

```mermaid
sequenceDiagram
    participant L as Lifecycle server
    participant V as Egress vault
    participant I as Identity provider
    participant S as Request signer
    participant A as Quotes API
    L->>L: Authorize caller and profile
    L->>V: Install scoped grant
    V->>I: Bind expected principal
    I-->>V: Bound identity and expiry
    V-->>L: Confirm active binding
    L->>L: Start guest
    Note over V,S: Guest sends POST /v1/quotes
    V->>V: Check policy, scope and digest
    V->>S: Sign with bound identity
    S-->>V: Proof headers
    V->>V: Validate headers and revision
    V->>A: Forward signed request
    A-->>V: 200 after verification
    L->>V: Withdraw grant
    V->>V: Invalidate binding and release identity
    V-->>L: Confirm removal
    Note over V,S: Same guest repeats the POST
    V->>A: Unsigned if network policy permits
    A-->>V: 401
```

### Notes/Constraints/Caveats

Start with a fresh Docker bridge sandbox, a dedicated egress sidecar, one trusted operator, a finite timeout, transparent credential proxying and default-deny egress with an explicit allow rule. Initially, a managed grant occupies the whole vault. The guest must trust the proxy CA. Egress terminates TLS on the selected route and authenticates the upstream TLS endpoint.

Any process able to issue the allowed operation from that sandbox can use the grant. Authorize only operations appropriate for the whole workload. In-process providers and signers are trusted components. Interface boundaries help maintainers replace them but provide no isolation from a malicious implementation.

### Risks and Mitigations

| Risk | Control |
| --- | --- |
| An untrusted caller selects credentials or routes | Resolve a profile only under the caller's authorization. Reject unknown and unauthorized profiles identically. Keep signer selection, credential references and routing out of caller input. |
| The wrong provider or signer activates | Pin the expected principal within its provider namespace. Validate the configured pair, evidence, permitted outputs and deadline during activation. Fail closed on mismatch. |
| A sidecar receives excessive authority | Prefer a protected signing handle with enforced scope or a short-lived delegated credential. A process holding a raw agent key can sign outside local policy. |
| Proof leakage or replay | Enforce header limits, suppression and response redaction. Log decisions without credentials, proofs or payloads. Receivers verify freshness and keep replay state shared across replicas. |
| A stale result outlives a grant | Invalidate on scope loss and recheck the grant after each signing call. Discard late results. Bound authority by the shortest applicable deadline. |

## Design Details

### Admission and activation

The following fragment illustrates a possible field in `POST /v1/sandboxes`. The stable API shape is open for discussion.

```json
{
  "agentIdentity": {
    "profile": "catalog-quotes"
  }
}
```

The lifecycle server maps the caller and profile to a server-controlled grant. For example, an operator authorizes one catalog identity for `POST https://quotes.example.test/v1/quotes` for at most three minutes. Permission to create ordinary sandboxes does not imply permission to use a profile.

Bind the grant to the sandbox ID, unique incarnation, approved profile revision, operation and absolute deadline. Use the private bootstrap path to deliver it. Start the workload only after authenticated egress confirms the expected grant, scope and incarnation.

| Condition | Proposed create result |
| --- | --- |
| Profile omitted | Existing sandbox creation behavior |
| Malformed request or unsupported runtime, proxy or policy | `400` |
| Unknown profile or unauthorized caller | `403` |
| Missing implementation, incompatible pair, invalid evidence or absent activation acknowledgement | `503` and cleanup before guest start |

### Identity providers and request signers

Use the existing [`ResolverClient`](../components/egress/pkg/credentialvault/resolver_client.go) as the boundary between the vault and a local adapter. Keep [`CredentialProvider`](../components/egress/pkg/credentialvault/resolver_auth.go) focused on authenticating egress to an external resolver. That credential has a different audience from the proof sent to the destination API.

The following Go sketch illustrates two replaceable dependencies inside the adapter. The interfaces are proposed internal types. They do not change the exchange wire protocol.

```go
type BoundIdentity interface {
	PrincipalID() string
	ExpiresAt() time.Time
	Close() error
}

type IdentityProvider[I BoundIdentity] interface {
	Bind(context.Context, Grant) (I, error)
}

type RequestSigner[I BoundIdentity] interface {
	Sign(context.Context, I, SigningInput) (map[string]string, error)
}
```

- **Identity provider.** At activation, `Bind` resolves the trusted identity reference in the grant, verifies provider-specific evidence and returns the canonical principal, expiry and a provider-specific signing handle. The adapter checks the returned principal against the profile. The handle stays private to the trusted implementation.
- **Request signer.** For each authorized request, `Sign` receives the bound identity and a read-only projection of the verified request. `SigningInput` contains the scheme, authority, method, exact path and SHA-256 digest of the forwarded bytes. It excludes raw bodies, arbitrary guest headers and routing controls. The signer returns candidate proof headers.
- **Vault adapter.** OpenSandbox checks policy, scope, validity, timeouts and revision, validates the candidate headers and derives suppression and redaction before returning a `ResolverDecision`. A signer cannot authorize a route, replace the principal or supply a pre-approved decision.

At startup, inject a set of factories for supported provider and signer pairs into the egress activation path. Each factory creates a `ResolverClient` for one grant and returns a function to release it. Operators select among these pairs through trusted configuration. Neither the lifecycle server nor the request handler needs to branch on a provider name or URI scheme.

Use a small shared interface for `I` when several providers offer the same capabilities. For example, a local keystore and a remote signing service could each expose a key ID and a signing operation alongside `BoundIdentity`. A request signer that needs only those capabilities would work with either source. An ANS signer also needs registration evidence. Its identity interface can require that evidence without adding ANS fields to every identity or inspecting concrete provider types.

| Example | Identity provider | Request signer | Receiver checks |
| --- | --- | --- | --- |
| ANS reference flow | A dedicated registered agent with current status and log evidence | ANS-6 Method B produces `DPoP`, `X-SCITT-Receipt` and `X-ANS-Status-Token` | Trusted log, full agent name, registration ID, proof, request content, freshness and replay |
| Illustrative alternative | An operator-managed service identity bound to a trusted key reference | An [HTTP Message Signatures](https://www.rfc-editor.org/rfc/rfc9421.html) profile signs the method, authority, path and content digest | Local key-to-principal policy, required signed components, content digest, freshness and replay |

Only the ANS flow has a runnable prototype. The second row illustrates the contract and makes no claim of built-in support. A deployment can change its credential source while retaining a compatible signer. A different proof scheme requires a receiver that understands it. Reject incompatible combinations at activation and never fall back to a weaker scheme.

### Request processing

1. Match network policy and the vault binding before invoking the signer. Check the sandbox subject, incarnation, scheme, SNI, authority including port, method and exact path. Reject ambiguous routes and conflicting credential headers.
2. Use `bodyDigest: sha256` with the existing fixed-length buffer ceiling of 1 MiB or a smaller operator limit. Reject unsupported framing or oversized bodies for the protected operation. This initial profile requires receivers to reject query strings because the common input covers only the path.
3. Call the bound signer under the request deadline. Require fresh proof material even for retries. Keep the existing concurrency and timeout limits. Reject empty, incomplete, duplicate or unexpected headers. Apply the same name, size and value checks as external resolution, followed by the vault's [redaction rules](../components/egress/pkg/credentialvault/resolver_redaction.go).
4. Before injecting, recheck the binding revision, principal, deadline and policy. Discard stale results. Only the destination service can decide whether a verified identity may perform the requested operation.

### Lifetime and withdrawal

Cap signing at the earliest of the sandbox deadline, operator lease, credential expiry and evidence expiry. Renewing the sandbox cannot extend the grant. Refresh evidence only within the approved scope. Extending or changing a grant requires fresh authorization.

While the grant owns the entire vault, an authorized operator can withdraw it with `DELETE /v1/sandboxes/{sandboxId}/credential-vault`. Reject attempts to patch or replace managed credentials. Invalidate the binding first, cancel outstanding resolutions, discard late results and call `Close` once after outstanding users release the identity. Acknowledge withdrawal only after confirmed invalidation. If egress cannot confirm withdrawal, report that state and isolate or stop the workload where immediate removal is required.

A request already sent can still complete. Removing the grant leaves network policy and the external agent registration unchanged. A restart or replacement must require fresh admission. A future implementation could share lifecycle events with proposed OSEP-0051 while keeping proof generation separate from token caching.

### Prototype evidence and limits

The [Docker demo](https://github.com/kperry-godaddy/OpenSandbox/blob/ef3fab90b144b6a7de1360bb163b7c203e672fa1/docs/examples/ans-agent-identity.md) implements the ANS path directly. The [egress provider](https://github.com/kperry-godaddy/OpenSandbox/blob/ef3fab90b144b6a7de1360bb163b7c203e672fa1/components/egress/pkg/credentialvault/agent_identity.go) implements `ResolverClient` and constructs the ANS signer itself. The separate provider and signer interfaces and the proposed `agentIdentity.profile` field are design work. The demo uses `extensions["agent.identity"]` and an operator-owned `[egress.agent_identity]` configuration.

The prototype trusts a single operator API key. It checks the binding before guest start. The server sends a dedicated test key through an owner-only bootstrap file. Egress removes the file and signs in memory. Protected signing handles, multi-user authorization and live refresh remain open work.

The receiver uses [ans-sdk-go v0.2.0](https://github.com/agentnameservice/ans-sdk-go/tree/v0.2.0), a local log, short-lived synthetic evidence and an in-memory replay cache. Both ends use a dedicated URI-bound test credential under [ANS-6 Method B](https://github.com/agentnameservice/ans-spec/blob/969461878c1b7c13e15edfba6ae6bbe3a7da1fb3/spec/ans-6-agent-authentication.md) revision 1. Shared or URI-independent credentials require revision 2, which is outside this prototype. Pin the allowed revision by trusted policy and never downgrade on failure.

| Observed with the same workload image | Result |
| --- | --- |
| Request another agent at creation | Lifecycle rejects the request with `403` |
| A sends an authorized quote request | The service verifies the registration and body and returns `200` |
| A requests an unbound route or B requests a quote without a grant | The service returns `401` |
| Withdraw A's grant and repeat the request while A is running | The service returns `401` |

## Test Plan

- **Substitution.** Run the same grant tests with two test identity sources and two compatible test signers. Swap each independently. Verify identical route checks, revision handling, redaction and withdrawal. Reject missing, mismatched or expired identities before guest start.
- **Admission.** Exercise omitted profiles, caller authorization, unsupported runtimes, policy checks, unavailable profiles and incompatible sidecars. Verify partial provisioning leaves no running guest.
- **Egress.** A denied route must never reach the signer. Cover digest boundaries, header conflicts, malformed provider output, deadlines and unchanged behavior for ordinary and external exchange credentials.
- **Lifecycle.** Test withdrawal during signing, late results, expiration, renewal, restart, teardown and exactly-once cleanup. Inspect guest state, Docker metadata, vault responses and logs for accidental disclosure.
- **Receiver.** Exercise proof verification, changed content, unexpected queries, duplicate proofs across replicas, expired evidence and unavailable replay storage. Verify interoperability with a real registration before general availability.
- **End to end.** Reproduce the table above and compare startup time, request latency, memory and evidence size with an external resolver using the same scope.

## Drawbacks

In-process signers add code and key custody responsibilities to a trusted component. Protocol dependencies may affect binary size and release cadence. Body verification requires buffering. An exclusive grant prevents unrelated vault bindings. Operators need compatible servers, egress components and receivers.

## Alternatives

- **External OSEP-0025 resolver.** Already viable for operators with signing infrastructure. It isolates protocol dependencies, while the operator coordinates grant activation and withdrawal with the sandbox lifecycle.
- **Server-issued sandbox identity.** Proposed OSEP-0051 may suffice when a gateway trusts the deployment and authorizes sandbox IDs. A service authorizing an agent across deployments needs a mapping or its own agent proof.
- **Workload SDK.** Fits applications trusted to hold their own credentials. Requires changes to the application and places signing authority inside the guest.

## Infrastructure Needed

The prototype needs a Linux Docker daemon, a matching server and sidecar, and a local verifier. A production deployment needs a trusted profile configuration, protected signing authority, provider-specific evidence refresh and receiver replay storage. OpenSandbox need not run a central identity registry.

## Upgrade & Migration Strategy

Disable profiles by default. Older servers can ignore experimental extension keys. Before exposing a stable field, agree on capability negotiation or a versioned create path that prevents requests from reaching unsupported servers. Require support across eligible replicas, confirm activation before guest start and align the lifecycle schema, SDKs, CLI, configuration and documentation.

Roll out capable egress images and servers before enabling profiles. For rollback, disable new grants, withdraw or drain existing ones, confirm invalidation and then downgrade. Ordinary sandbox requests require no migration.

### Questions for maintainers

1. Should the lifecycle grant extend OSEP-0025 or have a separate proposal?
2. Is the existing resolver boundary the right place to compose an identity provider and a request signer? Which other signing profiles would this input exclude?
3. Which activation and invalidation events should agent proofs share with the sandbox tokens in proposed OSEP-0051?

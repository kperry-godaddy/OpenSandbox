// Copyright 2026 The OpenSandbox Authors
//
// Licensed under the Apache License, Version 2.0 (the "License");
// you may not use this file except in compliance with the License.
// You may obtain a copy of the License at
//
//     http://www.apache.org/licenses/LICENSE-2.0
//
// Unless required by applicable law or agreed to in writing, software
// distributed under the License is distributed on an "AS IS" BASIS,
// WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
// See the License for the specific language governing permissions and
// limitations under the License.

package credentialvault

import (
	"crypto/sha256"
	"encoding/json"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/agentnameservice/ans-sdk-go/pop"
	"github.com/agentnameservice/ans-sdk-go/verify/scitt"
	"github.com/stretchr/testify/require"

	"github.com/alibaba/opensandbox/egress/pkg/policy"
)

func testIdentityPolicy(t *testing.T) *policy.NetworkPolicy {
	t.Helper()
	return testCredentialPolicy(t, `{"defaultAction":"deny","egress":[{"action":"allow","target":"quotes.example.test"}]}`)
}

func identityDirectory(t *testing.T, grant identityGrant) string {
	t.Helper()
	dir := t.TempDir()
	data, err := json.Marshal(grant)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(filepath.Join(dir, "agent-identity.json"), data, 0o400))
	return dir
}

func TestANSRequest(t *testing.T) {
	now := time.Now()
	g := fixtureIdentity(t, now)
	g.ExpiresAt = now.Add(time.Minute).Unix()
	dir := identityDirectory(t, g)
	pol := testIdentityPolicy(t)
	store := testResolverReadyStore()
	subject := g.SandboxID
	handler := NewResolveHandler(func(*http.Request) (ResolveAccess, *ResolveAccessError) {
		return ResolveAccess{Store: store, SandboxID: subject}, nil
	})
	h := &resolveHarness{store: store, handler: handler}
	require.NoError(t, store.LoadAgentIdentity(dir, subject, pol, func() time.Time { return now }))
	require.NoFileExists(t, filepath.Join(dir, "agent-identity.json"))
	state, err := store.Sanitized()
	require.NoError(t, err)
	require.Len(t, state.Bindings, 1)
	require.Equal(t, "sha256", state.Bindings[0].Auth.BodyDigest)
	require.Equal(t, "agent-identity", state.Bindings[0].Name)
	public, err := json.Marshal(state)
	require.NoError(t, err)
	require.NotContains(t, string(public), "privateKey")
	require.NotContains(t, string(public), identityEndpoint)
	require.Error(t, store.ValidateActiveAgainstPolicy(testCredentialPolicy(t, `{"defaultAction":"allow","egress":[{"action":"allow","target":"quotes.example.test"}]}`)))
	_, err = store.PreparePatch(MutationRequest{}, pol)
	require.Error(t, err)
	_, err = store.PrepareReplace(ReplaceRequest{}, pol)
	require.Error(t, err)
	_, _, err = store.Replace(ReplaceRequest{}, pol)
	require.Error(t, err)
	body := []byte(`{"sku":"123"}`)
	request := fmt.Sprintf(`{"binding":"agent-identity","sni":"%s","request":{"scheme":"https","host":"%s","port":443,"method":"POST","path":"%s","bodySha256":"%x"}}`, testOrigin, testOrigin, quotePath, sha256.Sum256(body))
	response := h.postResolve(request)
	require.Equal(t, http.StatusOK, response.Code)
	var result resolveEndpointResponse
	require.NoError(t, json.Unmarshal(response.Body.Bytes(), &result))
	require.Len(t, result.Headers, 3)
	require.Len(t, result.SuppressHeaders, 3)
	headers := http.Header{}
	for _, v := range result.Headers {
		headers.Add(v.Name, v.Value)
	}
	evidence, err := scitt.ExtractHeaders(headers)
	require.NoError(t, err)
	keys, err := scitt.NewKeyStore([]string{g.Identity.RootKey})
	require.NoError(t, err)
	replay := pop.NewMemoryReplayCache(t.Context(), 16)
	verify := func(b []byte) (*pop.CallerIdentity, error) {
		return pop.VerifyCaller(t.Context(), headers.Get(pop.DPoPHeader), evidence, "POST", "https://"+testOrigin+quotePath, keys, replay,
			pop.WithExpectedAnsName(testAgent), pop.WithVerifyOptions(pop.WithReceivedContent(func() ([]byte, error) { return b, nil })))
	}
	_, err = verify([]byte("different"))
	require.Error(t, err)
	caller, err := verify(body)
	require.NoError(t, err)
	require.Equal(t, testRegistration, caller.AgentID)
	_, err = verify(body)
	require.Error(t, err)
	subject = "sandbox-b"
	require.NotEqual(t, http.StatusOK, h.postResolve(request).Code)
	subject = g.SandboxID
	require.NotEqual(t, http.StatusOK, h.postResolve(strings.Replace(request, quotePath, quotePath+"?other", 1)).Code)
	now = now.Add(time.Minute)
	require.NotEqual(t, http.StatusOK, h.postResolve(request).Code)
	now = now.Add(-time.Minute)
	_, err = store.Patch(MutationRequest{}, pol)
	require.Error(t, err)
	require.NoError(t, store.Delete())
	require.Empty(t, handler.clients, "the resolver cache must not retain the private signer")
	require.NotEqual(t, http.StatusOK, h.postResolve(request).Code)
	_, err = store.Create(CreateRequest{Credentials: []Credential{{Name: "agent-identity", Source: json.RawMessage(`{"type":"exchange","endpoint":"native:agent-identity"}`)}}}, pol)
	require.Error(t, err)
}

func TestANSAdmission(t *testing.T) {
	now := time.Now()
	grant := fixtureIdentity(t, now)
	_, err := grant.Identity.verifyEvidence("unrelated.example.test", now.Unix())
	require.ErrorContains(t, err, "receipt does not match")
	for _, tc := range []struct {
		name   string
		change func(*identityGrant)
	}{
		{"subject", func(g *identityGrant) { g.SandboxID = "different" }},
		{"expired", func(g *identityGrant) { g.ExpiresAt = now.Unix() }},
		{"empty id", func(g *identityGrant) { g.Identity.AgentID = "" }},
		{"wrong id", func(g *identityGrant) { g.Identity.AgentID = "1c9366b5-64a5-47e3-9b3b-bbc763a33f0a" }},
		{"name", func(g *identityGrant) { g.Identity.Name = "ans://v1.0.0.wrong.example.test" }},
		{"invalid key", func(g *identityGrant) { g.Identity.PrivateKey = []byte("invalid") }},
		{"unrelated key", func(g *identityGrant) { g.Identity.PrivateKey = fixtureIdentity(t, now).Identity.PrivateKey }},
		{"bad cert", func(g *identityGrant) { g.Identity.Certificate = nil }},
		{"wrong root", func(g *identityGrant) { g.Identity.RootKey = "unknown" }},
		{"missing receipt", func(g *identityGrant) { g.Identity.Receipt = nil }},
		{"invalid status", func(g *identityGrant) { g.Identity.StatusToken = []byte{0} }},
		{"host selector", func(g *identityGrant) { g.Identity.Host = "*.example.test" }},
		{"bad path", func(g *identityGrant) { g.Identity.Path = "/v1/*" }},
		{"query", func(g *identityGrant) { g.Identity.Path = "/v1?x" }},
		{"over limit", func(g *identityGrant) { g.Identity.Receipt = make([]byte, 6145) }},
		{"stale token", func(g *identityGrant) { *g = fixtureIdentity(t, now.Add(-11*time.Minute)) }},
		{"future token", func(g *identityGrant) { *g = fixtureIdentity(t, now.Add(10*time.Second)) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			g := grant
			tc.change(&g)
			s := testResolverReadyStore()
			err := s.LoadAgentIdentity(identityDirectory(t, g), grant.SandboxID, testIdentityPolicy(t), func() time.Time { return now })
			require.Error(t, err)
			_, err = s.Sanitized()
			require.ErrorIs(t, err, ErrNotFound)
		})
	}
}

func TestANSStartup(t *testing.T) {
	grant := fixtureIdentity(t, time.Now())
	pol := testIdentityPolicy(t)
	load := func(dir string, s *Store, p *policy.NetworkPolicy) error {
		return s.LoadAgentIdentity(dir, grant.SandboxID, p, time.Now)
	}
	t.Run("optional and single use", func(t *testing.T) {
		s := testResolverReadyStore()
		require.NoError(t, load("", s, nil))
		dir := identityDirectory(t, grant)
		require.NoError(t, load(dir, s, pol))
		require.ErrorIs(t, load(identityDirectory(t, grant), s, pol), ErrExists)
		require.NoError(t, s.Delete())
		require.NoError(t, load(dir, s, pol))
		_, err := s.Sanitized()
		require.ErrorIs(t, err, ErrNotFound)
	})
	t.Run("unreadable or malformed", func(t *testing.T) {
		dir := t.TempDir()
		file := filepath.Join(dir, "agent-identity.json")
		require.NoError(t, os.WriteFile(file, []byte("{"), 0o400))
		require.Error(t, load(dir, testResolverReadyStore(), pol))
		require.NoFileExists(t, file)
		require.NoError(t, os.Mkdir(file, 0o700))
		require.Error(t, load(dir, testResolverReadyStore(), pol))
	})
	t.Run("invalid policy or runtime", func(t *testing.T) {
		for _, p := range []*policy.NetworkPolicy{nil, {DefaultAction: policy.ActionAllow}, testExchangePolicy(t)} {
			require.Error(t, load(identityDirectory(t, grant), testResolverReadyStore(), p))
		}
		unconfigured := NewStore(nil, func() bool { return true })
		require.Error(t, load(identityDirectory(t, grant), unconfigured, pol))
		noAuth := testResolverReadyStore()
		noAuth.requireToken = func() bool { return false }
		require.Error(t, load(identityDirectory(t, grant), noAuth, pol))
		require.Error(t, testResolverReadyStore().bindIdentity(Match{}, pol, nil))
	})
}

func TestANSScope(t *testing.T) {
	now := time.Now()
	g := fixtureIdentity(t, now)
	original := now
	for _, tc := range []struct {
		name   string
		change func(*ResolveInput)
	}{
		{"wrong sandbox", func(in *ResolveInput) { in.Subject = "other" }},
		{"binding", func(in *ResolveInput) { in.Binding = "other" }},
		{"credential", func(in *ResolveInput) { in.Credential = "other" }},
		{"scheme", func(in *ResolveInput) { in.Destination.Scheme = "http" }},
		{"authority", func(in *ResolveInput) { in.Destination.Authority = testOrigin + ":8443" }},
		{"sni", func(in *ResolveInput) { in.Destination.SNI = "other.test" }},
		{"host", func(in *ResolveInput) { in.Request.Host = "other.test" }},
		{"method", func(in *ResolveInput) { in.Request.Method = "GET" }},
		{"path", func(in *ResolveInput) { in.Request.Path = "/orders" }},
		{"digest", func(in *ResolveInput) { in.Request.BodySHA256 = "" }},
		{"authorization", func(in *ResolveInput) { in.Request.Headers = map[string]string{"authorization": "present"} }},
		{"proof", func(in *ResolveInput) { in.Request.Headers = map[string]string{"dpop": "present"} }},
		{"token", func(in *ResolveInput) { in.Request.Headers = map[string]string{"x-ans-status-token": "present"} }},
		{"receipt", func(in *ResolveInput) { in.Request.Headers = map[string]string{"x-scitt-receipt": "present"} }},
		{"expiry", func(*ResolveInput) { now = now.Add(10 * time.Minute) }},
	} {
		t.Run(tc.name, func(t *testing.T) {
			now = original
			provider, err := newANSIdentity(g, func() time.Time { return now })
			require.NoError(t, err)
			input := ResolveInput{Subject: g.SandboxID, Credential: "agent-identity", Binding: "agent-identity",
				Destination: ResolveDestination{Scheme: "https", Authority: testOrigin + ":443", SNI: testOrigin},
				Request:     ResolveRequestFrame{Method: "POST", Host: testOrigin, Path: quotePath, BodySHA256: fmt.Sprintf("%x", sha256.Sum256(nil))}}
			tc.change(&input)
			decision, err := provider.Resolve(t.Context(), input)
			require.Error(t, err)
			require.Nil(t, decision)
		})
	}
}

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
	"context"
	"crypto/ecdsa"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/hex"
	"encoding/json"
	"errors"
	"net/http"
	"os"
	"path"
	"path/filepath"
	"strings"
	"time"

	"github.com/agentnameservice/ans-sdk-go/models"
	"github.com/agentnameservice/ans-sdk-go/pop"
	"github.com/agentnameservice/ans-sdk-go/verify"
	"github.com/agentnameservice/ans-sdk-go/verify/scitt"
	"github.com/google/uuid"

	"github.com/alibaba/opensandbox/egress/pkg/policy"
)

const (
	identityBinding = "agent-identity"
	// No public exchange endpoint can select a process-local provider.
	identityEndpoint = "native:agent-identity"
)

var errManagedIdentity = errors.New("a lifecycle-managed identity can only be revoked by deleting the vault")

type identityGrant struct {
	SandboxID string     `json:"sandboxId"`
	ExpiresAt int64      `json:"expiresAt"`
	Identity  ansProfile `json:"identity"`
}

type ansProfile struct {
	Name        string `json:"name"`
	AgentID     string `json:"agentId"`
	Host        string `json:"host"`
	Path        string `json:"path"`
	RootKey     string `json:"rootKey"`
	PrivateKey  []byte `json:"privateKey"` // #nosec G117 -- Decoded only from the root-only bootstrap file, never a vault response.
	Certificate []byte `json:"certificate"`
	Receipt     []byte `json:"receipt"`
	StatusToken []byte `json:"statusToken"`
}

// LoadAgentIdentity consumes an optional, single-use grant before the sidecar
// starts serving. The private profile never enters a vault snapshot.
func (v *Store) LoadAgentIdentity(dir, subject string, pol *policy.NetworkPolicy, now func() time.Time) error {
	if dir == "" {
		return nil
	}
	filename := filepath.Join(dir, "agent-identity.json")
	data, err := os.ReadFile(filename)
	if errors.Is(err, os.ErrNotExist) {
		return nil
	}
	if err != nil {
		return err
	}
	defer clear(data)
	// A restart must not recreate a grant withdrawn by deleting the vault.
	if err := os.Remove(filename); err != nil {
		return err
	}
	var grant identityGrant
	err = json.Unmarshal(data, &grant)
	defer clear(grant.Identity.PrivateKey)
	if err != nil || subject == "" || grant.SandboxID != subject {
		return errors.New("invalid agent identity grant")
	}
	if v.liveAdmission || v.requireToken == nil || !v.requireToken() {
		return errors.New("agent identity requires an authenticated classic sidecar")
	}
	if pol == nil || !pol.AllowsEntireHostSelector(grant.Identity.Host) {
		return errors.New("agent identity requires an allowed egress host")
	}
	provider, err := newANSIdentity(grant, now)
	if err != nil {
		return err
	}
	match := Match{Schemes: []string{"https"}, Hosts: []string{provider.host}, Methods: []string{http.MethodPost}, Paths: []string{provider.route}}
	return v.bindIdentity(match, pol, provider)
}

func (v *Store) bindIdentity(match Match, pol *policy.NetworkPolicy, client ResolverClient) error {
	v.mu.Lock()
	defer v.mu.Unlock()
	if v.exists {
		return ErrExists
	}
	b, err := v.normalizeBinding(Binding{Name: identityBinding, Match: match, Auth: Auth{Credential: identityBinding, BodyDigest: "sha256"}})
	if err != nil {
		return err
	}
	credentials := map[string]record{identityBinding: {
		Name: identityBinding, Revision: 1, SourceType: "exchange", Source: &exchangeSource{endpoint: identityEndpoint}, local: client,
	}}
	bindings := map[string]Binding{identityBinding: b}
	if err := v.validateCandidate(credentials, bindings, pol); err != nil {
		return err
	}
	v.publishLocked(true, 1, credentials, bindings)
	return nil
}

type ansIdentity struct {
	subject, host, route string
	signer               *pop.Signer
	receipt, status      string
	now                  func() time.Time
	expiresAt            int64
}

func newANSIdentity(grant identityGrant, now func() time.Time) (*ansIdentity, error) {
	p := grant.Identity
	current := now()
	name, err := verify.ParseAnsName(p.Name)
	if err != nil || uuid.Validate(p.AgentID) != nil || grant.ExpiresAt <= current.Unix() {
		return nil, errors.New("invalid or expired ANS registration grant")
	}
	host, err := normalizeCredentialHost(p.Host)
	if err != nil || host != p.Host || strings.Contains(host, "*") || !strings.HasPrefix(p.Path, "/") ||
		path.Clean(p.Path) != p.Path || strings.ContainsAny(p.Path, "*%?#\\") {
		return nil, errors.New("ANS requires an exact HTTPS route")
	}
	private, err := x509.ParsePKCS8PrivateKey(p.PrivateKey)
	key, ok := private.(*ecdsa.PrivateKey)
	if err != nil || !ok {
		return nil, errors.New("invalid ANS identity key")
	}
	cert, err := x509.ParseCertificate(p.Certificate)
	if err != nil || current.Before(cert.NotBefore) || !current.Before(cert.NotAfter) || cert.IsCA ||
		cert.KeyUsage&x509.KeyUsageDigitalSignature == 0 || cert.VerifyHostname(name.Host) != nil ||
		len(cert.URIs) != 1 || cert.URIs[0].String() != p.Name {
		return nil, errors.New("invalid dedicated ANS identity certificate")
	}
	signer, err := pop.NewSigner(key, p.Certificate)
	if err != nil {
		return nil, errors.New("ANS key and certificate must be a matching P-256 pair")
	}
	expiry, err := p.verifyEvidence(name.Host, current.Unix())
	if err != nil {
		return nil, err
	}
	return &ansIdentity{subject: grant.SandboxID, host: host, route: p.Path, signer: signer,
		receipt: base64.StdEncoding.EncodeToString(p.Receipt), status: base64.StdEncoding.EncodeToString(p.StatusToken),
		now: now, expiresAt: min(grant.ExpiresAt, cert.NotAfter.Unix(), expiry)}, nil
}

func (p ansProfile) verifyEvidence(agentHost string, now int64) (int64, error) {
	if base64.StdEncoding.EncodedLen(max(len(p.Receipt), len(p.StatusToken))) > maxResolverValueBytes {
		return 0, errors.New("ANS evidence exceeds the header limit")
	}
	roots, err := scitt.NewKeyStore([]string{p.RootKey})
	if err != nil {
		return 0, errors.New("invalid ANS log key")
	}
	token, err := scitt.VerifyStatusTokenAt(p.StatusToken, roots, 0, now)
	if err != nil {
		return 0, errors.New("invalid ANS status token")
	}
	st := &token.Payload
	if st.Status != scitt.StatusActive || st.Iat > now || st.Exp <= now || st.AgentID != p.AgentID || st.AnsName != p.Name ||
		!scitt.MatchesIdentityCert(st, sha256.Sum256(p.Certificate)) {
		return 0, errors.New("ANS token does not authorize this registration and certificate")
	}
	receipt, err := scitt.VerifyReceipt(p.Receipt, roots)
	var leaf struct {
		Payload models.TransparencyLogV1 `json:"payload"`
	}
	if err != nil || json.Unmarshal(receipt.EventBytes, &leaf) != nil {
		return 0, errors.New("invalid ANS receipt")
	}
	event := leaf.Payload.Producer.Event
	if event.ANSID != p.AgentID || event.ANSName != p.Name || event.Agent.Host != agentHost {
		return 0, errors.New("receipt does not match the ANS registration")
	}
	return st.Exp, nil
}

func (a *ansIdentity) Resolve(ctx context.Context, in ResolveInput) (*ResolverDecision, error) {
	req, dest := in.Request, in.Destination
	if in.Subject != a.subject || in.Credential != identityBinding || in.Binding != identityBinding || a.now().Unix() >= a.expiresAt ||
		dest.Scheme != "https" || dest.Authority != a.host+":443" || dest.SNI != a.host || req.Host != a.host ||
		req.Method != http.MethodPost || req.Path != a.route || !validBodySHA256(req.BodySHA256) {
		return nil, resolverErrorf(ResolverDenied, "agent_identity_scope")
	}
	for header := range req.Headers {
		switch strings.ToLower(header) {
		case "authorization", "dpop", "x-ans-status-token", "x-scitt-receipt":
			return nil, resolverErrorf(ResolverDenied, "agent_identity_conflict")
		}
	}
	var digest [sha256.Size]byte
	if _, err := hex.Decode(digest[:], []byte(req.BodySHA256)); err != nil {
		return nil, err
	}
	proof, err := a.signer.Sign(ctx, req.Method, "https://"+a.host+a.route, pop.WithContentDigest(digest))
	if err != nil || len(proof) > maxResolverValueBytes {
		return nil, resolverErrorf(ResolverDenied, "agent_identity_sign")
	}
	return deriveResolverDecision(map[string]string{pop.DPoPHeader: proof, scitt.HeaderReceipt: a.receipt, scitt.HeaderStatusToken: a.status}, nil), nil
}

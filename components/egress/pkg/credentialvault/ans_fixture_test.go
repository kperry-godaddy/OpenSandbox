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
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"testing"
	"time"

	"github.com/agentnameservice/ans-sdk-go/pop"
	"github.com/agentnameservice/ans-sdk-go/verify/scitt"
	"github.com/fxamacker/cbor/v2"
	"github.com/miekg/dns"
	"github.com/stretchr/testify/require"
)

const (
	testAgent        = "ans://v1.0.0.catalog.example.test"
	testRegistration = "2c9366b5-64a5-47e3-9b3b-bbc763a33f0a"
	testOrigin       = "quotes.example.test"
	quotePath        = "/v1/quotes"
)

func identityKey(t *testing.T) *ecdsa.PrivateKey {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return key
}

func fixtureCBOR(t *testing.T, value any) []byte {
	t.Helper()
	b, err := cbor.Marshal(value)
	require.NoError(t, err)
	return b
}

// A one-leaf test log keeps the receipt and status signatures independent of the agent.
func fixtureIdentity(t *testing.T, now time.Time) identityGrant {
	t.Helper()
	logKey, key := identityKey(t), identityKey(t)
	spki, err := x509.MarshalPKIXPublicKey(&logKey.PublicKey)
	require.NoError(t, err)
	id := sha256.Sum256(spki)
	name, err := url.Parse(testAgent)
	require.NoError(t, err)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(1), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(20 * time.Minute),
		DNSNames: []string{"catalog.example.test"}, URIs: []*url.URL{name}, KeyUsage: x509.KeyUsageDigitalSignature,
		ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}}
	cert, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	sign := func(payload []byte, inclusion bool) []byte {
		protected := map[int]any{1: -7, 4: id[:4]}
		extra := map[int]any{}
		if inclusion {
			protected[395] = 1
			extra[396] = map[int]uint64{-1: 1, -2: 0}
		}
		header := fixtureCBOR(t, protected)
		digest, hashErr := scitt.ComputeSigStructureDigest(header, payload)
		require.NoError(t, hashErr)
		r, s, signErr := ecdsa.Sign(rand.Reader, logKey, digest[:])
		require.NoError(t, signErr)
		sig := make([]byte, 64)
		r.FillBytes(sig[:32])
		s.FillBytes(sig[32:])
		return fixtureCBOR(t, cbor.Tag{Number: 18, Content: []any{header, extra, payload, sig}})
	}
	fp := sha256.Sum256(cert)
	fingerprints := []any{map[string]any{"fingerprint": fp[:], "cert_type": string(scitt.CertTypeX509OVClient)}}
	status := fixtureCBOR(t, map[int]any{1: testRegistration, 2: string(scitt.StatusActive), 3: now.Unix(), 4: now.Add(10 * time.Minute).Unix(), 5: testAgent, 6: fingerprints})
	event := map[string]any{"ansId": testRegistration, "ansName": testAgent, "agent": map[string]string{"host": leaf.DNSNames[0], "version": "v1.0.0"}}
	receipt, err := json.Marshal(map[string]any{"payload": map[string]any{"producer": map[string]any{"event": event}}})
	require.NoError(t, err)
	return identityGrant{
		SandboxID: "sandbox-a", ExpiresAt: now.Add(15 * time.Minute).Unix(),
		Identity: ansProfile{Name: testAgent, AgentID: testRegistration, Host: testOrigin, Path: quotePath, PrivateKey: der, Certificate: cert,
			Receipt: sign(receipt, true), StatusToken: sign(status, false), RootKey: fmt.Sprintf("demo-log+%x+%s", id[:4], base64.StdEncoding.EncodeToString(spki))},
	}
}

// TestANSDemoSetup runs on the control plane. The verifier gets only its
// own TLS material and the public log key, never the agent's private key.
func TestANSDemoSetup(t *testing.T) {
	dir := os.Getenv("ANS_DEMO_SETUP")
	if dir == "" {
		t.Skip("run scripts/ans_demo.py")
	}
	now := time.Now()
	profile := fixtureIdentity(t, now).Identity
	data, err := json.Marshal(profile)
	require.NoError(t, err)
	write := func(name string, b []byte) {
		t.Helper()
		require.NoError(t, os.WriteFile(filepath.Join(dir, name), b, 0o600))
	}
	write("identity.json", data)
	write("log.pub", []byte(profile.RootKey))
	key := identityKey(t)
	leaf := &x509.Certificate{SerialNumber: big.NewInt(2), NotBefore: now.Add(-time.Minute), NotAfter: now.Add(time.Hour),
		DNSNames: []string{testOrigin}, IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	cert, err := x509.CreateCertificate(rand.Reader, leaf, leaf, key.Public(), key)
	require.NoError(t, err)
	der, err := x509.MarshalPKCS8PrivateKey(key)
	require.NoError(t, err)
	write("origin.pem", pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: cert}))
	write("origin.key", pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// TestANSDemoOrigin runs on an isolated Docker bridge. Only the synthetic
// quotes host resolves, and only an authenticated caller can get a price.
func TestANSDemoOrigin(t *testing.T) {
	if os.Getenv("ANS_DEMO_ORIGIN") != "1" {
		t.Skip("run scripts/ans_demo.py")
	}
	logKey, err := os.ReadFile("/tmp/log.pub")
	require.NoError(t, err)
	keys, err := scitt.NewKeyStore([]string{string(logKey)})
	require.NoError(t, err)
	hostname, err := os.Hostname()
	require.NoError(t, err)
	ip, err := net.ResolveIPAddr("ip4", hostname)
	require.NoError(t, err)
	dnsServer := &dns.Server{Addr: ":53", Net: "udp", Handler: dns.HandlerFunc(func(w dns.ResponseWriter, m *dns.Msg) {
		reply := new(dns.Msg).SetReply(m)
		if len(m.Question) != 1 || m.Question[0].Name != testOrigin+"." {
			reply.Rcode = dns.RcodeNameError
		} else if m.Question[0].Qtype == dns.TypeA {
			reply.Answer = []dns.RR{&dns.A{Hdr: dns.RR_Header{Name: testOrigin + ".", Rrtype: dns.TypeA, Class: dns.ClassINET, Ttl: 30}, A: ip.IP}}
		}
		_ = w.WriteMsg(reply)
	})}
	go func() {
		if err := dnsServer.ListenAndServe(); err != nil {
			t.Error(err)
		}
	}()
	verify := pop.Middleware(keys, pop.NewMemoryReplayCache(t.Context(), 1024), pop.WithTrustedHosts(testOrigin),
		pop.WithMaxContentBytes(64<<10), pop.WithMiddlewareCallerOptions(pop.WithExpectedAnsName(testAgent)))
	quotes := http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		caller, ok := pop.CallerFromContext(r.Context())
		if !ok || caller.AgentID != testRegistration || r.Method != http.MethodPost || r.URL.RequestURI() != quotePath {
			http.Error(w, "forbidden", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(map[string]string{"agent": caller.AnsName, "registration": caller.AgentID, "price": "19.95"})
	})
	origin := &http.Server{Addr: ":443", ReadHeaderTimeout: 3 * time.Second, ReadTimeout: 10 * time.Second, Handler: verify(quotes)}
	require.NoError(t, origin.ListenAndServeTLS("/tmp/origin.pem", "/tmp/origin.key"))
}

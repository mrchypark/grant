package api

import (
	"crypto/x509"
	"github.com/mrchypark/grant/internal/grant"
	"net"
	"net/http"
	"net/http/httptest"
	"net/url"
	"os"
	"testing"
	"time"
)

// Explicit loopback handoff only. The user issuer is synthetic; service
// credentials are always checked by the supplied local OAuth server.
func TestDelegationLocalHTTP(t *testing.T) {
	if os.Getenv("GRANT_LOCAL_DELEGATION") != "1" {
		t.Skip("local integration only")
	}
	runProviderReplica(t, func(t *testing.T, cfg grant.Config, voter *grant.Store, lc grant.Config, replica *grant.Store) {
		endpoint := os.Getenv("GRANT_DELEGATION_INTROSPECTION_URL")
		u, e := url.Parse(endpoint)
		if e != nil || (u.Scheme != "https" && u.Scheme != "http") || !(net.ParseIP(u.Hostname()).IsLoopback() || u.Hostname() == "localhost") || u.User != nil || u.RawQuery != "" || u.Fragment != "" {
			t.Fatal("expected loopback introspection endpoint")
		}
		d := &grant.DelegationConfig{Issuer: os.Getenv("GRANT_DELEGATION_ISSUER"), Endpoint: endpoint, ClientID: os.Getenv("GRANT_DELEGATION_CLIENT_ID"), Secret: os.Getenv("GRANT_DELEGATION_CLIENT_SECRET")}
		if d.Issuer == "" || d.ClientID == "" || d.Secret == "" {
			t.Fatal("missing delegation settings")
		}
		if ca := os.Getenv("SSL_CERT_FILE"); ca != "" {
			pem, err := os.ReadFile(ca)
			if err != nil {
				t.Fatal(err)
			}
			tr := http.DefaultTransport.(*http.Transport).Clone()
			tr.TLSClientConfig.RootCAs = x509.NewCertPool()
			if !tr.TLSClientConfig.RootCAs.AppendCertsFromPEM(pem) {
				t.Fatal("invalid SSL_CERT_FILE")
			}
			prev := http.DefaultTransport
			http.DefaultTransport = tr
			defer func() { tr.CloseIdleConnections(); http.DefaultTransport = prev }()
		}
		cfg.Delegation = d
		lc.Delegation = d
		cfg.Security.MasterKey = "fixture-master"
		seedTaskFixture(t, voter)
		if worker, aud := os.Getenv("GRANT_LOCAL_ACTOR_CLIENT_ID"), os.Getenv("GRANT_LOCAL_AUDIENCE"); worker != "" || aud != "" {
			id, err := grant.NewService(cfg, voter).RegisterDelegationClient(t.Context(), grant.DelegationClient{Issuer: d.Issuer, ClientID: worker, Audience: aud, OrganizationID: "conalog-grant", ApplicationID: "executor", ProviderID: "operable"})
			if err != nil {
				t.Fatal(err)
			}
			t.Logf("registrationId=%s", id)
		}
		main := httptest.NewServer(New(grant.NewService(cfg, voter), false))
		defer main.Close()
		reader := httptest.NewServer(New(grant.NewService(lc, replica), true))
		defer reader.Close()
		t.Logf("Grant main=%s learner=%s", main.URL, reader.URL)
		deadline := time.NewTimer(5 * time.Minute)
		defer deadline.Stop()
		ticker := time.NewTicker(time.Second)
		defer ticker.Stop()
		for {
			select {
			case <-deadline.C:
				return
			case <-ticker.C:
				if path := os.Getenv("GRANT_LOCAL_STOP_FILE"); path != "" {
					if _, e := os.Stat(path); e == nil {
						return
					}
				}
			}
		}
	})
}

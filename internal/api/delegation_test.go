package api

import (
	"context"
	"encoding/json"
	"fmt"
	"github.com/mrchypark/grant/internal/grant"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

func TestDelegationHTTP(t *testing.T) { runProviderReplica(t, testDelegation) }
func testDelegation(t *testing.T, cfg grant.Config, voter *grant.Store, lc grant.Config, replica *grant.Store) {
	idp := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		client, password, ok := r.BasicAuth()
		if !ok || client != "reader" || password != "test" || r.Method != "POST" {
			t.Error("missing introspection credentials")
			w.WriteHeader(401)
			return
		}
		switch r.FormValue("token") {
		case "service":
			fmt.Fprint(w, `{"active":true,"aud":["data"],"client_id":"worker","exp":4102444800}`)
		case "wrong":
			fmt.Fprint(w, `{"active":true,"aud":"data","client_id":"other","exp":4102444800}`)
		case "multi":
			fmt.Fprint(w, `{"active":true,"aud":["data","other"],"client_id":"worker","exp":4102444800}`)
		case "expired":
			fmt.Fprint(w, `{"active":true,"aud":"data","client_id":"worker","exp":1}`)
		case "outage":
			w.WriteHeader(503)
		default:
			fmt.Fprint(w, `{"active":false}`)
		}
	}))
	defer idp.Close()
	cfg.Security.MasterKey = "fixture-master"
	cfg.Delegation = &grant.DelegationConfig{Issuer: idp.URL, Endpoint: idp.URL, ClientID: "reader", Secret: "test"}
	lc.Delegation = cfg.Delegation
	main := New(grant.NewService(cfg, voter), false)
	reader := main
	exec := seedTaskFixture(t, voter)
	call := func(h http.Handler, m, path, token, data string, status int) map[string]any {
		t.Helper()
		r := httptest.NewRequest(m, path, strings.NewReader(data))
		r.Header.Set("Content-Type", "application/json")
		r.Header.Set("X-Organization-ID", "conalog-grant")
		if token == "admin" {
			r.Header.Set("X-Grant-Master-Key", cfg.Security.MasterKey)
		} else {
			r.Header.Set("Authorization", "Bearer "+token)
		}
		if strings.HasSuffix(path, "/delegated-check") {
			r.Header.Set("X-Grant-App-Auth-Key", cfg.Security.AppAuthKey)
		}
		w := httptest.NewRecorder()
		h.ServeHTTP(w, r)
		if w.Code != status {
			t.Fatalf("%s %d want %d: %s", path, w.Code, status, w.Body.String())
		}
		var out map[string]any
		if status != 204 {
			if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
				t.Fatal(err)
			}
		}
		return out
	}
	const clients = "/api/v1/admin/delegation-clients"
	const tasks = "/api/v1/orgs/conalog-grant/delegations"
	const check = "/api/v2/providers/operable/authz/delegated-check"
	const tuple = `"action":"operable.row.read","resource":{"provider":"operable","type":"row","id":"allowed"}`
	registration := fmt.Sprintf(`{"issuer":%q,"clientId":"worker","organizationId":"conalog-grant","applicationId":"executor","providerId":"operable","audience":"data"}`, idp.URL)
	reg := call(main, "POST", clients, "admin", registration, 201)["registrationId"].(string)
	fixtureToken := "fixture-token"
	if v, ok := testMgmtBearers.Load(voter); ok {
		fixtureToken = v.(string)
	}
	issue := func() string {
		return call(main, "POST", tasks, fixtureToken, fmt.Sprintf(`{"registrationId":%q,"expiresAt":"2099-01-01T00:00:00Z","permissions":[{%s}]}`, reg, tuple), 201)["delegationId"].(string)
	}
	id := issue()
	body := func() string { return fmt.Sprintf(`{"delegationId":%q,%s}`, id, tuple) }
	assert := func(token, data string, want bool) {
		t.Helper()
		if v := call(reader, "POST", check, token, data, 200)["allowed"]; v != want {
			t.Fatalf("allowed=%v want %v", v, want)
		}
	}
	assert("service", body(), true)
	assert("wrong", body(), false)
	assert("service", strings.Replace(body(), "allowed", "other", 1), false)
	for _, tok := range []string{"multi", "expired", "refresh"} {
		call(reader, "POST", check, tok, body(), 401)
	}
	call(reader, "POST", check, "outage", body(), 503)
	call(reader, "POST", check, "service", strings.Replace(body(), "{", `{"subject":"x",`, 1), 422)
	exec("UPDATE role_bindings SET state='disabled' WHERE id='provider-binding'")
	assert("service", body(), false)
	exec("UPDATE role_bindings SET state='active' WHERE id='provider-binding'")
	call(main, "DELETE", tasks+"/"+id, fixtureToken, "", 204)
	assert("service", body(), false)
	id = issue()
	exec("DELETE FROM application_grant_actions WHERE application_grant_id='approval'")
	exec("INSERT INTO application_grant_actions VALUES('approval','operable.row.read')")
	assert("service", body(), false)
	id = issue()
	assert("service", body(), true)
	call(main, "DELETE", clients+"/"+reg, "admin", "", 204)
	assert("service", body(), false)
	call(main, "POST", clients, "admin", registration, 409)
}
func seedTaskFixture(t *testing.T, voter *grant.Store) func(string) {
	ctx := context.Background()
	exec := func(q string) {
		t.Helper()
		if _, err := voter.Exec(ctx, q); err != nil {
			t.Fatal(err)
		}
	}
	exec("INSERT INTO applications(id,organization_id,slug,name,application_type,app_type,first_party,consent_policy,active,provisioning_status,created_by_user_id,created_at,updated_at) VALUES('executor','conalog-grant','executor','Executor','confidential','server',0,'explicit',1,'ready','conalog-grant','now','now')")
	exec("UPDATE actions SET grantable_to_applications=1 WHERE id='operable.row.read'")
	exec("INSERT INTO application_actions VALUES('executor','operable.row.read')")
	exec("INSERT INTO application_grants(id,user_id,application_id,organization_id,status,consented_at,created_at,updated_at) VALUES('approval','conalog-grant','executor','conalog-grant','active','now','now','now')")
	exec("INSERT INTO application_grant_actions VALUES('approval','operable.row.read')")
	return exec
}

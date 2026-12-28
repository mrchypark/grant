package api

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync/atomic"
	"testing"
	"time"

	"github.com/mrchypark/grant/internal/grant"
)

func TestEnsureUserProfileFromUserInfoAndOrgMembersAPI(t *testing.T) {
	jwks := newTestJWKS(t, "grant")

	var userInfoMode atomic.Value
	var userInfoCalls atomic.Int64
	userInfoMode.Store("full")
	userInfo := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		userInfoCalls.Add(1)
		if r.Header.Get("Authorization") == "" {
			w.WriteHeader(http.StatusUnauthorized)
			return
		}
		w.Header().Set("Content-Type", "application/json")
		switch userInfoMode.Load().(string) {
		case "full":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":            "sub-alice",
				"name":           "Alice Park",
				"email":          "alice@example.test",
				"email_verified": true,
			})
		case "given_family_unverified":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":            "sub-bob",
				"given_name":     " Bob ",
				"family_name":    " Kim ",
				"email":          "unverified@example.test",
				"email_verified": false,
			})
		case "sub_mismatch":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":            "wrong-sub",
				"name":           "Spoofed Name",
				"email":          "spoofed@example.test",
				"email_verified": true,
			})
		case "updated_bob":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":            "sub-bob",
				"given_name":     "Robert",
				"family_name":    "Kim",
				"email":          "bob@example.test",
				"email_verified": true,
			})
		case "redirect":
			http.Redirect(w, r, "/elsewhere", http.StatusFound)
		case "oversized":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":            "sub-oversized",
				"name":           strings.Repeat("a", 300),
				"email":          "ok@example.test",
				"email_verified": true,
			})
		case "email_only":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":            "sub-emailonly",
				"email":          "only@example.test",
				"email_verified": true,
			})
		case "email_only_alice":
			_ = json.NewEncoder(w).Encode(map[string]any{
				"sub":            "sub-alice",
				"email":          "alice2@example.test",
				"email_verified": true,
			})
		case "huge_body":
			_, _ = w.Write([]byte(`{"sub":"sub-huge","name":"Huge","pad":"` + strings.Repeat("x", (64<<10)+16) + `"}`))
		case "error":
			w.WriteHeader(http.StatusInternalServerError)
		}
	}))
	defer userInfo.Close()

	cfg := grant.Config{
		Security: grant.SecurityConfig{
			BootstrapUserID: "owner",
			MasterKey:       "master-secret",
			AppAuthKey:      "app-secret",
		},
		Auth: grant.AuthConfig{
			JWT: grant.JWTConfig{
				JWKSURL:     jwks.server.URL,
				UserInfoURL: userInfo.URL,
				Issuer:      jwks.issuer,
				Audience:    jwks.aud,
			},
		},
		Database: grant.DatabaseConfig{
			DataDir:                t.TempDir(),
			DefaultReadConsistency: grant.ReadStrong,
		},
	}
	store, err := grant.OpenStore(context.Background(), cfg)
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	if err := store.EnsureBootstrapData(context.Background()); err != nil {
		t.Fatal(err)
	}
	svc := grant.NewService(cfg, store)
	s := New(svc, false)

	callEnsure := func(token string) grant.EnsuredUserView {
		t.Helper()
		req := httptest.NewRequest("POST", "/api/v1/me/ensure", nil)
		req.Header.Set("Authorization", "Bearer "+token)
		w := httptest.NewRecorder()
		s.ServeHTTP(w, req)
		if w.Code != http.StatusOK {
			t.Fatalf("POST /api/v1/me/ensure got %d: %s", w.Code, w.Body.String())
		}
		var out grant.EnsuredUserView
		if err := json.Unmarshal(w.Body.Bytes(), &out); err != nil {
			t.Fatal(err)
		}
		return out
	}

	// 1. Alice: access token has no name/email; /userinfo supplies name + verified email.
	aliceTok := jwks.sign(t, "sub-alice", "app-1", time.Now().Add(time.Hour))
	aliceEnsured := callEnsure(aliceTok)
	aliceUser, err := store.GetUserWithConsistency(context.Background(), aliceEnsured.UserID, grant.ReadStrong)
	if err != nil || aliceUser.DisplayName != "Alice Park" || aliceUser.Email == nil || *aliceUser.Email != "alice@example.test" {
		t.Fatalf("unexpected alice user: %+v err=%v", aliceUser, err)
	}

	// 2. If /userinfo subsequently fails, re-running /api/v1/me/ensure must NOT overwrite Alice's profile with sub.
	userInfoMode.Store("error")
	callEnsure(aliceTok)
	aliceUser, err = store.GetUserWithConsistency(context.Background(), aliceEnsured.UserID, grant.ReadStrong)
	if err != nil || aliceUser.DisplayName != "Alice Park" || aliceUser.Email == nil || *aliceUser.Email != "alice@example.test" {
		t.Fatalf("profile overwritten on userinfo error: %+v err=%v", aliceUser, err)
	}

	// 3. Bob: /userinfo returns given_name + family_name with email_verified=false -> displayName set, email stays nil.
	userInfoMode.Store("given_family_unverified")
	bobTok := jwks.sign(t, "sub-bob", "app-1", time.Now().Add(time.Hour))
	bobEnsured := callEnsure(bobTok)
	bobUser, err := store.GetUserWithConsistency(context.Background(), bobEnsured.UserID, grant.ReadStrong)
	if err != nil || bobUser.DisplayName != "Bob Kim" || bobUser.Email != nil {
		t.Fatalf("unexpected bob user (unverified email must be ignored): %+v err=%v", bobUser, err)
	}

	// 4. Bob later verifies email & updates name -> re-running /api/v1/me/ensure backfills/updates profile.
	userInfoMode.Store("updated_bob")
	callEnsure(bobTok)
	bobUser, err = store.GetUserWithConsistency(context.Background(), bobEnsured.UserID, grant.ReadStrong)
	if err != nil || bobUser.DisplayName != "Robert Kim" || bobUser.Email == nil || *bobUser.Email != "bob@example.test" {
		t.Fatalf("expected bob profile update: %+v err=%v", bobUser, err)
	}

	// 5. Sub mismatch in /userinfo response must be ignored (fallback to sub, email nil).
	userInfoMode.Store("sub_mismatch")
	charlieTok := jwks.sign(t, "sub-charlie", "app-1", time.Now().Add(time.Hour))
	charlieEnsured := callEnsure(charlieTok)
	charlieUser, err := store.GetUserWithConsistency(context.Background(), charlieEnsured.UserID, grant.ReadStrong)
	if err != nil || charlieUser.DisplayName != "sub-charlie" || charlieUser.Email != nil {
		t.Fatalf("sub mismatch should be ignored: %+v err=%v", charlieUser, err)
	}

	// 6. Enroll Alice (owner) and Bob (member) into an organization and verify GET /api/v1/orgs/{orgId}/members returns displayName & email.
	if _, err := svc.CreateOrganizationAdmin(context.Background(), grant.CreateOrganizationInput{
		ID:          "org-profile",
		Name:        "Profile Org",
		OwnerUserID: aliceEnsured.UserID,
	}); err != nil {
		t.Fatal(err)
	}
	if _, err := store.EnrollActiveMember(context.Background(), "org-profile", bobEnsured.UserID); err != nil {
		t.Fatal(err)
	}

	req := httptest.NewRequest("GET", "/api/v1/orgs/org-profile/members", nil)
	req.Header.Set("Authorization", "Bearer "+aliceTok)
	req.Header.Set("X-Organization-ID", "org-profile")
	w := httptest.NewRecorder()
	s.ServeHTTP(w, req)
	if w.Code != http.StatusOK {
		t.Fatalf("GET /api/v1/orgs/org-profile/members got %d: %s", w.Code, w.Body.String())
	}
	var members []grant.OrganizationMembership
	if err := json.Unmarshal(w.Body.Bytes(), &members); err != nil {
		t.Fatal(err)
	}
	if len(members) != 2 {
		t.Fatalf("expected 2 members, got %+v", members)
	}
	byID := map[string]grant.OrganizationMembership{}
	for _, m := range members {
		byID[m.UserID] = m
	}
	if m := byID[aliceEnsured.UserID]; m.DisplayName != "Alice Park" || m.Email == nil || *m.Email != "alice@example.test" {
		t.Fatalf("alice member missing profile fields: %+v", m)
	}
	if m := byID[bobEnsured.UserID]; m.DisplayName != "Robert Kim" || m.Email == nil || *m.Email != "bob@example.test" {
		t.Fatalf("bob member missing profile fields: %+v", m)
	}

	// 7. Redirect, oversized name (>255B printable), email-only first insert, no-downgrade on existing user, and >64KiB body rejection.
	userInfoMode.Store("redirect")
	redirTok := jwks.sign(t, "sub-redir", "app-1", time.Now().Add(time.Hour))
	redirEnsured := callEnsure(redirTok)
	redirUser, err := store.GetUserWithConsistency(context.Background(), redirEnsured.UserID, grant.ReadStrong)
	if err != nil || redirUser.DisplayName != "sub-redir" || redirUser.Email != nil {
		t.Fatalf("redirect should fall back to sub: %+v err=%v", redirUser, err)
	}

	userInfoMode.Store("oversized")
	overTok := jwks.sign(t, "sub-oversized", "app-1", time.Now().Add(time.Hour))
	overEnsured := callEnsure(overTok)
	overUser, err := store.GetUserWithConsistency(context.Background(), overEnsured.UserID, grant.ReadStrong)
	if err != nil || overUser.DisplayName != "ok@example.test" || overUser.Email == nil || *overUser.Email != "ok@example.test" {
		t.Fatalf("oversized name (>255B) must be ignored in favor of verified email: %+v err=%v", overUser, err)
	}

	userInfoMode.Store("email_only")
	emailOnlyTok := jwks.sign(t, "sub-emailonly", "app-1", time.Now().Add(time.Hour))
	emailOnlyEnsured := callEnsure(emailOnlyTok)
	emailOnlyUser, err := store.GetUserWithConsistency(context.Background(), emailOnlyEnsured.UserID, grant.ReadStrong)
	if err != nil || emailOnlyUser.DisplayName != "only@example.test" || emailOnlyUser.Email == nil || *emailOnlyUser.Email != "only@example.test" {
		t.Fatalf("email-only /userinfo first insert should set displayName to email: %+v err=%v", emailOnlyUser, err)
	}

	// Existing user with real displayName ("Alice Park") must NOT be downgraded to email on email-only /userinfo.
	userInfoMode.Store("email_only_alice")
	callEnsure(aliceTok)
	aliceUser, err = store.GetUserWithConsistency(context.Background(), aliceEnsured.UserID, grant.ReadStrong)
	if err != nil || aliceUser.DisplayName != "Alice Park" || aliceUser.Email == nil || *aliceUser.Email != "alice2@example.test" {
		t.Fatalf("real displayName must not be downgraded to email: %+v err=%v", aliceUser, err)
	}

	userInfoMode.Store("huge_body")
	hugeTok := jwks.sign(t, "sub-huge", "app-1", time.Now().Add(time.Hour))
	hugeEnsured := callEnsure(hugeTok)
	hugeUser, err := store.GetUserWithConsistency(context.Background(), hugeEnsured.UserID, grant.ReadStrong)
	if err != nil || hugeUser.DisplayName != "sub-huge" || hugeUser.Email != nil {
		t.Fatalf("oversized >64KiB userinfo body must be rejected: %+v err=%v", hugeUser, err)
	}

	// 8. Inactive user calling /api/v1/me/ensure must fail with 403 WITHOUT calling /userinfo or mutating profile.
	if _, err := svc.SetUserActiveAdmin(context.Background(), bobEnsured.UserID, false); err != nil {
		t.Fatal(err)
	}
	userInfoMode.Store("full")
	beforeCalls := userInfoCalls.Load()
	reqInactive := httptest.NewRequest("POST", "/api/v1/me/ensure", nil)
	reqInactive.Header.Set("Authorization", "Bearer "+bobTok)
	wInactive := httptest.NewRecorder()
	s.ServeHTTP(wInactive, reqInactive)
	if wInactive.Code != http.StatusForbidden {
		t.Fatalf("inactive ensure expected 403, got %d: %s", wInactive.Code, wInactive.Body.String())
	}
	if userInfoCalls.Load() != beforeCalls {
		t.Fatalf("inactive user must not trigger outbound /userinfo call")
	}

	// 9. ValidateJWTConfig enforces HTTPS for non-loopback GRANT_JWT_USERINFO_URL.
	for _, tc := range []struct {
		url     string
		wantErr bool
	}{
		{"https://idp.example.com/oidc/userinfo", false},
		{"http://127.0.0.1:8080/oidc/userinfo", false},
		{"http://idp.example.com/oidc/userinfo", true},
		{"https://user:pass@idp.example.com/userinfo", true},
		{"https://idp.example.com/userinfo#frag", true},
	} {
		err := grant.ValidateJWTConfig(grant.JWTConfig{
			JWKSURL:     "https://idp.example.com/jwks",
			UserInfoURL: tc.url,
			Issuer:      "https://idp.example.com",
			Audience:    "grant",
		})
		if (err != nil) != tc.wantErr {
			t.Fatalf("ValidateJWTConfig(UserInfoURL=%q) err=%v wantErr=%v", tc.url, err, tc.wantErr)
		}
	}
}

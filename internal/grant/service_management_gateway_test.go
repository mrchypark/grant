package grant

import "testing"

func TestGatewayNativeManagementUsesExactLocalAuthority(t *testing.T) {
	ctx, svc, _, calls := managementPrincipalFixture(t)
	initialCalls := *calls
	lifecycleExec(t, ctx, svc, "INSERT INTO user_identities(id,user_id,provider,issuer,collection_id,external_user_id,created_at,updated_at) VALUES('management-gateway','owner','gateway','','','scoped-operator','now','now')")
	svc.cfg.Auth = AuthConfig{ProviderMode: "gateway"}
	ctx = WithTrustedGatewayIdentity(ctx, ExternalIdentity{Provider: "gateway", ExternalUserID: "scoped-operator", TokenClientID: "management-pep", TokenAudience: "management-pep", Active: true, UserInfoVerified: true})
	actor, err := svc.AuthorizePlatformManagement(ctx, "", "owner", "admin.provider.create")
	if err != nil || actor != "owner" {
		t.Fatalf("native gateway platform authority: %q %v", actor, err)
	}
	if _, err = svc.AuthorizePlatformManagement(ctx, "", "owner", "admin.provider.update"); ErrorStatus(err) != 403 {
		t.Fatalf("ungranted action admitted: %v", err)
	}
	if _, err = svc.AuthorizePlatformManagement(ctx, "", "tenant", "admin.provider.create"); ErrorStatus(err) != 403 {
		t.Fatalf("tenant became platform operator: %v", err)
	}
	lifecycleExec(t, ctx, svc, "UPDATE role_bindings SET state='disabled' WHERE id='management-user'")
	if _, err = svc.AuthorizePlatformManagement(ctx, "", "owner", "admin.provider.create"); ErrorStatus(err) != 403 {
		t.Fatalf("management revocation not enforced: %v", err)
	}
	if *calls != initialCalls {
		t.Fatal("gateway management contacted IdP")
	}
}

package grant

import (
	"context"
	"testing"
)

func TestNewApplicationStartsUnprovisionedWithoutTrust(t *testing.T) {
	ctx := context.Background()
	cfg := Config{Database: DatabaseConfig{DataDir: t.TempDir()}}
	store, e := OpenStore(ctx, cfg)
	if e != nil {
		t.Fatal(e)
	}
	defer store.Close()
	if e = store.EnsureBootstrapData(ctx); e != nil {
		t.Fatal(e)
	}
	a, e := NewService(cfg, store).CreateApplication(ctx, "conalog-grant", "conalog-grant", CreateApplicationInput{ID: "app", Slug: "app", Name: "App", ApplicationType: "confidential", AppType: "server", Active: true})
	if e != nil {
		t.Fatal(e)
	}
	if a.Application.FirstParty || a.Application.ConsentPolicy != "explicit" {
		t.Fatal("trust broadened")
	}
	if a.Application.ProvisioningStatus != "unprovisioned" || a.Application.RauthyClientID != nil {
		t.Fatal(a)
	}
}

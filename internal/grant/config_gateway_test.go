package grant

import (
	"encoding/json"
	"strings"
	"testing"

	"github.com/mrchypark/rhiza"
)

func TestGatewayConfigRequiresIndependentKeyWithoutIdP(t *testing.T) {
	t.Setenv("GRANT_MASTER_KEY", strings.Repeat("m", 32))
	t.Setenv("GRANT_APP_AUTH_KEY", strings.Repeat("a", 32))
	t.Setenv("GRANT_AUTH_PROVIDER", "gateway")
	for _, key := range []string{"", "short", strings.Repeat("m", 32), strings.Repeat("a", 32), strings.Repeat("g", 32)} {
		t.Setenv("GRANT_TRUSTED_GATEWAY_KEY", key)
		cfg, err := ConfigFromEnv()
		if key != strings.Repeat("g", 32) {
			if err == nil {
				t.Fatal("unsafe gateway key accepted")
			}
			continue
		}
		if err != nil || cfg.Auth.ProviderMode != "gateway" || cfg.Auth.Goauthy != nil || cfg.Auth.ExternalCheck != nil || cfg.Auth.PocketBase != nil {
			t.Fatalf("gateway without IdP configuration: %v", err)
		}
		if _, err = NewService(cfg, nil).externalIdentity(t.Context(), "Bearer unverified"); ErrorStatus(err) != 401 {
			t.Fatalf("unverified bearer accepted: %v", err)
		}
	}
}

func TestGatewayVoterAndLearnerConfigRecipe(t *testing.T) {
	const cluster = "gateway-integration-isolated"
	t.Setenv("GRANT_MASTER_KEY", strings.Repeat("m", 40))
	t.Setenv("GRANT_APP_AUTH_KEY", strings.Repeat("a", 40))
	t.Setenv("GRANT_TRUSTED_GATEWAY_KEY", strings.Repeat("g", 40))
	t.Setenv("GRANT_AUTH_PROVIDER", "gateway")
	t.Setenv("GRANT_RUNTIME_MODE", "embedded")
	t.Setenv("GRANT_LOCAL_NODE_ROLE", "voter")
	t.Setenv("GRANT_DATA_DIR", "/data/main")
	t.Setenv("GRANT_CLUSTER_ID", cluster)
	t.Setenv("GRANT_NODE_ID", "main")
	t.Setenv("GRANT_PEER_ADDR", "0.0.0.0:8100")
	t.Setenv("GRANT_CLUSTER_MEMBERS", `[{"node_id":"main","peer_url":"quic://grant-main:8100","token":"private-peer-token"}]`)
	t.Setenv("GRANT_RUNTIME_BIND_ADDR", "0.0.0.0:8200")
	t.Setenv("GRANT_REMOTE_API_SECRET", strings.Repeat("w", 40))
	t.Setenv("GRANT_READ_FENCE_KEY", strings.Repeat("f", 40))
	t.Setenv("GRANT_RHIZA_CONFIG_JSON", `{"Local":false,"AdminToken":"replica-sync-secret","ObjStoreProvider":"filesystem","ObjStoreDir":"/archive","ObjStoreDurability":"before-ack"}`)
	cfg, err := ConfigFromEnv()
	if err != nil {
		t.Fatal(err)
	}
	member := rhiza.Member{ID: "main", PeerURL: "quic://grant-main:8100", PublicKey: rhiza.PeerPublicKey(cluster, "main", "private-peer-token")}
	public, err := rhiza.NewReplicaMember(cluster, member)
	if err != nil {
		t.Fatal(err)
	}
	replica, err := json.Marshal(rhiza.ReplicaConfig{ClusterID: cluster, ReplicaID: "gateway-learner", AdminToken: "replica-sync-secret", Members: []rhiza.ReplicaMember{public}})
	if err != nil {
		t.Fatal(err)
	}
	t.Setenv("GRANT_LOCAL_NODE_ROLE", "learner")
	t.Setenv("GRANT_DATA_DIR", "/data/learner")
	t.Setenv("GRANT_NODE_ID", "gateway-learner")
	t.Setenv("GRANT_REMOTE_NODES", "http://grant-main:8200")
	t.Setenv("GRANT_RUNTIME_BIND_ADDR", "")
	t.Setenv("GRANT_REMOTE_API_SECRET", "")
	t.Setenv("GRANT_CLUSTER_MEMBERS", "")
	t.Setenv("GRANT_RHIZA_CONFIG_JSON", "")
	t.Setenv("GRANT_RHIZA_REPLICA_CONFIG_JSON", string(replica))
	cfg, err = ConfigFromEnv()
	if err != nil || cfg.Database.Replica.ClusterID != cluster || cfg.Database.Rhiza.PeerToken != "" || cfg.Database.RemoteAPISecret != "" {
		t.Fatalf("learner config did not isolate credentials: %v", err)
	}
}

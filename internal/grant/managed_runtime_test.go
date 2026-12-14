package grant

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/managedruntime"
	"github.com/mrchypark/rhiza/pkg/operator"
	"gopkg.in/yaml.v3"
)

var _ sqlEngine = (managedruntime.App)(nil)

func cleanAppEnvironment(t *testing.T) {
	t.Helper()
	for _, key := range []string{"RHIZA_APP_MODE", "RHIZA_PVC_CONFIG", "RHIZA_LOCAL", "RHIZA_CLUSTER_ID", "RHIZA_NODE_ID", "RHIZA_CLUSTER_MEMBERS", "RHIZA_DATA_DIR", "RHIZA_PEER_ADDR", "RHIZA_LEARNER", "RHIZA_BIND_ADDR", "RHIZA_CLUSTER_NAME", "RHIZA_CLUSTER_UID", "POD_NAME", "POD_UID", "POD_NAMESPACE", "GRANT_DATA_DIR", "GRANT_NODE_ID", "GRANT_CLUSTER_ID", "GRANT_PEER_ADDR", "GRANT_RUNTIME_MODE", "GRANT_LOCAL_NODE_ROLE", "GRANT_RHIZA_CONFIG_JSON", "GRANT_RHIZA_REPLICA_CONFIG_JSON", "GRANT_CLUSTER_MEMBERS", "GRANT_REMOTE_NODES", "GRANT_CLUSTER_RESTORE_SNAPSHOT", "GRANT_REMOTE_API_SECRET", "GRANT_READ_FENCE_KEY", "GRANT_RUNTIME_BIND_ADDR", "HQL_DATA_DIR"} {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatal(err)
		}
	}
}

func setManagedIdentity(t *testing.T) {
	t.Helper()
	t.Setenv("RHIZA_APP_MODE", "managed")
	for key, value := range map[string]string{"RHIZA_CLUSTER_NAME": "test", "RHIZA_CLUSTER_UID": "test-uid", "POD_NAME": "test-pod", "POD_UID": "test-pod-uid", "POD_NAMESPACE": "test-ns"} {
		t.Setenv(key, value)
	}
}

func TestManagedEnvironmentFailsClosed(t *testing.T) {
	for _, tc := range []struct{ name, key, value string }{
		{"complete", "", ""},
		{"stale-direct", "RHIZA_CLUSTER_ID", "stale"},
		{"stale-grant", "GRANT_RHIZA_CONFIG_JSON", "{}"},
		{"no-private-sql-without-credential", "GRANT_RUNTIME_BIND_ADDR", "127.0.0.1:8200"},
		{"no-native-listener", "RHIZA_BIND_ADDR", "127.0.0.1:8101"},
		{"no-restore", "GRANT_CLUSTER_RESTORE_SNAPSHOT", "stale.json"},
		{"no-passive-learner", "GRANT_LOCAL_NODE_ROLE", "learner"},
		{"incomplete-identity", "POD_UID", ""},
		{"no-direct-fallback", "RHIZA_APP_MODE", "direct"},
		{"unknown-mode", "RHIZA_APP_MODE", "typo"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cleanAppEnvironment(t)
			setManagedIdentity(t)
			if tc.key != "" {
				t.Setenv(tc.key, tc.value)
			}
			cfg := Config{Database: DatabaseConfig{DataDir: "ignored-default"}}
			err := loadDatabaseConfig(&cfg)
			if tc.key != "" {
				if err == nil {
					t.Fatal("conflicting managed configuration accepted")
				}
				return
			}
			if err != nil {
				t.Fatal(err)
			}
			if !cfg.Database.Managed || cfg.Database.DataDir != "" || cfg.Database.DefaultReadConsistency != ReadStrong || cfg.Database.OperatorBindAddr != "" {
				t.Fatal("managed authority was replaced by direct defaults")
			}
		})
	}
	t.Run("private-transport-does-not-override-engine", func(t *testing.T) {
		cleanAppEnvironment(t)
		setManagedIdentity(t)
		t.Setenv("GRANT_RUNTIME_BIND_ADDR", "127.0.0.1:8200")
		t.Setenv("GRANT_REMOTE_API_SECRET", strings.Repeat("r", 40))
		t.Setenv("GRANT_READ_FENCE_KEY", strings.Repeat("f", 40))
		cfg := Config{Security: SecurityConfig{MasterKey: "master", AppAuthKey: "app"}}
		if err := loadDatabaseConfig(&cfg); err != nil {
			t.Fatal(err)
		}
		if !cfg.Database.Managed || cfg.Database.RuntimeBindAddr != "127.0.0.1:8200" || cfg.Database.ReadFenceKey == "" {
			t.Fatal("managed private transport not loaded")
		}
		t.Setenv("GRANT_READ_FENCE_KEY", strings.Repeat("r", 40))
		if err := loadDatabaseConfig(&cfg); err == nil {
			t.Fatal("shared writer/fence credential accepted")
		}
	})
	t.Run("implicit-identity-is-not-direct", func(t *testing.T) {
		cleanAppEnvironment(t)
		t.Setenv("RHIZA_CLUSTER_UID", "partial")
		if err := loadDatabaseConfig(&Config{}); err == nil {
			t.Fatal("partial managed identity started a direct writer")
		}
	})
}

func TestDirectPVCRejectsLearnersAndDynamicMembership(t *testing.T) {
	for _, tc := range []struct {
		name   string
		change func(*rhiza.Config)
		reject bool
	}{
		{"fixed", func(*rhiza.Config) {}, false},
		{"dynamic", func(c *rhiza.Config) { c.EnableReconfiguration = true }, true},
		{"learner", func(c *rhiza.Config) { c.Learner = &rhiza.Member{ID: "n4"} }, true},
	} {
		t.Run(tc.name, func(t *testing.T) {
			cleanAppEnvironment(t)
			cfg := rhiza.Config{NodeID: "n1", ClusterID: "new", DataDir: t.TempDir(), Members: []rhiza.Member{{ID: "n1"}, {ID: "n2"}, {ID: "n3"}}}
			tc.change(&cfg)
			raw, err := json.Marshal(cfg)
			if err != nil {
				t.Fatal(err)
			}
			path := filepath.Join(t.TempDir(), "config.json")
			if err = os.WriteFile(path, raw, 0600); err != nil {
				t.Fatal(err)
			}
			t.Setenv("RHIZA_APP_MODE", "direct")
			t.Setenv("RHIZA_PVC_CONFIG", path)
			c := Config{}
			err = loadDatabaseConfig(&c)
			if (err != nil) != tc.reject {
				t.Fatalf("rejection=%v want=%v", err != nil, tc.reject)
			}
			if err == nil && (c.Database.Managed || c.Database.NodeID != "n1") {
				t.Fatal("fixed PVC mode lost")
			}
			if tc.reject {
				return
			}
			t.Setenv("GRANT_RUNTIME_BIND_ADDR", "127.0.0.1:8200")
			t.Setenv("GRANT_REMOTE_API_SECRET", strings.Repeat("r", 40))
			t.Setenv("GRANT_READ_FENCE_KEY", strings.Repeat("f", 40))
			if err = loadDatabaseConfig(&c); err != nil {
				t.Fatal(err)
			}
			if c.Database.RuntimeBindAddr != "127.0.0.1:8200" || c.Database.RemoteAPISecret == "" || c.Database.ReadFenceKey == "" {
				t.Fatal("explicit direct transport silently ignored")
			}
			t.Setenv("GRANT_MASTER_KEY", "test-master")
			t.Setenv("GRANT_APP_AUTH_KEY", "test-app")
			t.Setenv("GRANT_AUTH_PROVIDER", "pocketbase")
			t.Setenv("GRANT_POCKETBASE_BASE_URL", "http://127.0.0.1:9999")
			t.Setenv("GRANT_POCKETBASE_APPLICATION_ID", "test-app")
			full, err := ConfigFromEnv()
			if err != nil {
				t.Fatal(err)
			}
			if full.Database.RuntimeMode != "embedded" || full.Database.LocalNodeRole != "voter" || full.Database.DefaultReadConsistency != ReadLocal || full.Database.RuntimeBindAddr != "127.0.0.1:8200" {
				t.Fatal("ConfigFromEnv direct defaults or private transport changed")
			}
			t.Setenv("GRANT_READ_FENCE_KEY", strings.Repeat("r", 40))
			if _, err = ConfigFromEnv(); err == nil {
				t.Fatal("explicit direct shared writer/fence credential accepted")
			}
			t.Setenv("GRANT_READ_FENCE_KEY", strings.Repeat("f", 40))
			t.Setenv("GRANT_REMOTE_API_SECRET", "weak")
			if _, err = ConfigFromEnv(); err == nil {
				t.Fatal("explicit direct weak transport credential accepted")
			}
		})
	}
}

// A gate around a real local SQL engine proves Grant's routing only. This is
// not a managed Kubernetes runtime or evidence of upstream generation fencing.
type gatedSQL struct {
	sqlEngine
	blocked                       error
	queries, executes, migrations int
}

func (g *gatedSQL) Query(ctx context.Context, r rhiza.QueryRequest) (rhiza.QueryResponse, error) {
	g.queries++
	if g.blocked != nil {
		return rhiza.QueryResponse{}, g.blocked
	}
	return g.sqlEngine.Query(ctx, r)
}
func (g *gatedSQL) Execute(ctx context.Context, r rhiza.ExecuteRequest) (rhiza.ExecuteResponse, error) {
	g.executes++
	if g.blocked != nil {
		return rhiza.ExecuteResponse{}, g.blocked
	}
	return g.sqlEngine.Execute(ctx, r)
}
func (g *gatedSQL) Migrate(ctx context.Context, m []rhiza.Migration) error {
	g.migrations++
	if g.blocked != nil {
		return g.blocked
	}
	return g.sqlEngine.Migrate(ctx, m)
}

func TestManagedSQLRoutingAndUncertainOutcome(t *testing.T) {
	ctx := context.Background()
	db, err := rhiza.Open(ctx, rhiza.Config{Local: true, NodeID: "routing-test", DataDir: t.TempDir()})
	if err != nil {
		t.Fatal(err)
	}
	g := &gatedSQL{sqlEngine: db}
	cfg := Config{Database: DatabaseConfig{Managed: true, DefaultReadConsistency: ReadStrong, ReadFenceKey: strings.Repeat("f", 40), RemoteAPISecret: strings.Repeat("r", 40)}}
	store := &Store{cfg: cfg, db: g}
	defer store.Close()
	if err = store.Migrate(ctx); err != nil {
		t.Fatal(err)
	}
	if g.migrations != 1 {
		t.Fatal("managed migration did not use shared engine")
	}
	if _, err = store.Exec(ctx, "INSERT INTO users(id,display_name,created_at) VALUES('routing','Routing','now')"); err != nil {
		t.Fatal(err)
	}
	if rows, e := store.Query(ctx, ReadStrong, "SELECT id FROM users WHERE id='routing'"); e != nil || len(rows) != 1 {
		t.Fatal("real SQL readback failed")
	}
	if _, err = store.OperatorHandler(); err == nil {
		t.Fatal("managed engine exposed raw operator handler")
	}
	svc := NewService(cfg, store)
	before := g.queries
	if _, err = capabilityAuthorizationRead(ctx, svc, func(context.Context) (bool, error) { return true, nil }); err != nil {
		t.Fatal(err)
	}
	if g.queries <= before {
		t.Fatal("authorization fence bypassed shared SQL engine")
	}
	for _, path := range []string{"/read-fence", "/sql/query", "/sql/execute"} {
		request := httptest.NewRequest(http.MethodPost, path, strings.NewReader(`{}`))
		request.Header.Set("Authorization", "Bearer wrong")
		response := httptest.NewRecorder()
		store.RuntimeHandler().ServeHTTP(response, request)
		if response.Code != http.StatusUnauthorized {
			t.Fatalf("private path %s accepted wrong credential", path)
		}
	}
	request := httptest.NewRequest(http.MethodPost, "/sql/execute", strings.NewReader(`{"request_id":"routing-private","statements":[{"sql":"UPDATE users SET display_name='Private' WHERE id='routing'"}]}`))
	request.Header.Set("Authorization", "Bearer "+cfg.Database.RemoteAPISecret)
	response := httptest.NewRecorder()
	store.RuntimeHandler().ServeHTTP(response, request)
	if response.Code != http.StatusOK {
		t.Fatalf("private managed write status=%d", response.Code)
	}
	if rows, err := store.Query(ctx, ReadStrong, "SELECT display_name FROM users WHERE id='routing'"); err != nil || len(rows) != 1 || rowString(rows[0], "display_name") != "Private" {
		t.Fatal("private write not routed through same SQL engine")
	}
	g.blocked = rhiza.ErrCommitUnknown
	calls := g.executes
	if _, err = store.Exec(ctx, "DELETE FROM users WHERE id='routing'"); !errors.Is(err, rhiza.ErrCommitUnknown) || g.executes != calls+1 {
		t.Fatal("uncertain managed mutation retried or hidden")
	}
	migrations := g.migrations
	if err = store.Migrate(ctx); !errors.Is(err, rhiza.ErrCommitUnknown) || g.migrations != migrations+1 {
		t.Fatal("uncertain managed migration retried or hidden")
	}
	g.blocked = rhiza.ErrQuorumUnavailable
	if _, err = capabilityAuthorizationRead(ctx, svc, func(context.Context) (bool, error) {
		t.Fatal("fenced callback ran after authority failure")
		return true, nil
	}); ErrorStatus(err) != 503 {
		t.Fatal("authority failure did not fail closed")
	}
	request = httptest.NewRequest(http.MethodPost, "/read-fence", nil)
	request.Header.Set("Authorization", "Bearer "+cfg.Database.ReadFenceKey)
	response = httptest.NewRecorder()
	store.RuntimeHandler().ServeHTTP(response, request)
	if response.Code != 503 {
		t.Fatal("private fence bypassed failed engine")
	}
	for _, path := range []string{"/sql/query", "/sql/execute"} {
		body := `{"sql":"SELECT 1","consistency":"linearizable"}`
		if path == "/sql/execute" {
			body = `{"request_id":"failed-private","sql":"DELETE FROM users WHERE id='routing'"}`
		}
		request = httptest.NewRequest(http.MethodPost, path, strings.NewReader(body))
		request.Header.Set("Authorization", "Bearer "+cfg.Database.RemoteAPISecret)
		response = httptest.NewRecorder()
		store.RuntimeHandler().ServeHTTP(response, request)
		if response.Code == http.StatusOK {
			t.Fatalf("private path %s bypassed failed engine", path)
		}
	}
}

func TestManagedOverlayMatchesPinnedOperatorAPI(t *testing.T) {
	root := "../../deploy/overlays/rhiza-operator/"
	raw, err := os.ReadFile(root + "runtime.example.json")
	if err != nil {
		t.Fatal(err)
	}
	p, err := operator.DecodeV1Alpha2RuntimeProfile(bytes.NewReader(raw))
	if err != nil {
		t.Fatal(err)
	}
	if !p.EmbeddedRuntime || p.GuardOnly != nil || p.Storage.ObjStoreDurability != rhiza.ObjectStoreDurabilityBeforeAck {
		t.Fatal("unsupported or lossy profile selected")
	}
	raw, err = os.ReadFile(root + "cluster.yaml")
	if err != nil {
		t.Fatal(err)
	}
	var object map[string]any
	if err = yaml.Unmarshal(raw, &object); err != nil {
		t.Fatal(err)
	}
	object["metadata"].(map[string]any)["namespace"] = "grant"
	raw, err = json.Marshal(object)
	if err != nil {
		t.Fatal(err)
	}
	cluster, err := operator.DecodeV1Alpha2Cluster(raw)
	if err != nil {
		t.Fatal(err)
	}
	if err = operator.ValidateV1Alpha2Cluster(cluster); err != nil {
		t.Fatal(err)
	}
	ref := operator.V1Alpha2ClusterRef{Namespace: "grant", Name: "grant", UID: "synthetic-uid"}
	pod, err := operator.V1Alpha2ManagedSQLPodSpec(ref, p, cluster.Spec.Workload.PodTemplate.Spec.Containers)
	if err != nil {
		t.Fatal(err)
	}
	if err = operator.ApplyV1Alpha2PodTemplate(pod, cluster.Spec.Workload.PodTemplate); err != nil {
		t.Fatal(err)
	}
	if pod["serviceAccountName"] != "rhiza-managed-host" {
		t.Fatal("managed host identity missing")
	}
	// Same exact public builder must reject an embedded guarded-DR profile.
	p.GuardOnly = &operator.V1Alpha2GuardOnlyProfile{Version: operator.GuardOnlyVersion, WriterImage: p.InitImage, Service: "grant", Policy: operator.AutoPolicy{FailureGraceSeconds: 60, CooldownSeconds: 600, MaxRecoveriesPerDay: 1}}
	if _, err = operator.V1Alpha2ManagedSQLPodSpec(ref, p, cluster.Spec.Workload.PodTemplate.Spec.Containers); err == nil {
		t.Fatal("upstream unexpectedly accepted embedded generation-switch DR")
	}
}

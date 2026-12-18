package grant

import (
	"context"
	"fmt"
	"net"
	"net/http/httptest"
	"net/url"
	"os"
	"strings"
	"testing"
	"time"

	"github.com/mrchypark/rhiza"
)

// Real in-process QUIC voters and a passive learner. CI owns its Floci instance.
func TestDirectThreeVoterPassiveLearner(t *testing.T) {
	endpoint := os.Getenv("GRANT_DIRECT_HA_S3_ENDPOINT")
	if os.Getenv("GRANT_DIRECT_HA_CONTRACT") == "1" {
		ctx, cancel := context.WithTimeout(context.Background(), 3*time.Minute)
		defer cancel()
		t.Setenv("GRANT_SINGLE_VOTER_RESTORE_SCOPE", "direct-ha-"+independentToken())
		for _, image := range independentImages {
			if image.name == "s3" {
				runDirectThreeVoterPassiveLearner(t, restoreContractEmulator(t, ctx, image.name, image.image))
				return
			}
		}
		t.Fatal("missing pinned Floci S3 image")
	}
	if endpoint == "" {
		t.Skip("UNVERIFIED: requires GRANT_DIRECT_HA_CONTRACT=1 with native Docker or GRANT_DIRECT_HA_S3_ENDPOINT to an owned loopback Floci S3 emulator; no live-cloud fallback")
	}
	u, err := url.Parse(endpoint)
	if err != nil || u.Scheme != "http" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || u.Path != "" || u.Port() == "" || (u.Hostname() != "127.0.0.1" && u.Hostname() != "::1") {
		t.Fatal("direct HA fixture requires an explicit loopback HTTP emulator endpoint")
	}
	runDirectThreeVoterPassiveLearner(t, endpoint)
}

func runDirectThreeVoterPassiveLearner(t *testing.T, endpoint string) {
	t.Run("default", func(t *testing.T) { runDirectLearnerArchive(t, endpoint, false) })
	t.Run("inline-s2-v1", func(t *testing.T) { runDirectLearnerArchive(t, endpoint, true) })
}

func runDirectLearnerArchive(t *testing.T, endpoint string, inlineS2 bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 90*time.Second)
	defer cancel()
	const cluster = "direct-three-learner"
	members := []rhiza.Member{{ID: "n1"}, {ID: "n2"}, {ID: "n3"}}
	tokens := []string{strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)}
	addresses := make([]string, 3)
	for i := range members {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addresses[i] = conn.LocalAddr().String()
		if err = conn.Close(); err != nil {
			t.Fatal(err)
		}
		members[i].PeerURL = "quic://" + addresses[i]
		members[i].PublicKey = rhiza.PeerPublicKey(cluster, string(members[i].ID), tokens[i])
	}
	storage := rhiza.Config{ObjStoreProvider: "s3", ObjStoreBucket: "direct-ha-" + independentToken(), ObjStorePrefix: "fresh", ObjStoreDurability: rhiza.ObjectStoreDurabilityBeforeAck}
	// The passive OpenLearner reader has no codec flags in ReplicaConfig.
	// Select the archive format at creation on all three voters.
	storage.ObjStoreArchiveCompression = inlineS2
	storage.ObjStoreArchiveInline = inlineS2
	// The helper provisions only a new random disposable bucket via the real
	// S3 SDK, and registers verified bucket deletion after all owned DBs close.
	restoreObjectFixture(t, ctx, &storage, endpoint)
	stores := make([]*Store, 3)
	// Function defers run before testing.T cleanup callbacks: close every
	// started node even on partial startup failure, before any TempDir removal.
	defer func() {
		for i := range stores {
			if stores[i] != nil {
				if err := stores[i].Close(); err != nil {
					t.Error("owned voter cleanup failed")
				}
			}
		}
	}()
	for i := range members {
		cfg := Config{Database: DatabaseConfig{DataDir: t.TempDir(), RuntimeMode: "embedded", LocalNodeRole: "voter", DefaultReadConsistency: ReadStrong, ReadFenceKey: strings.Repeat("f", 40), Rhiza: storage}}
		cfg.Database.Rhiza.NodeID = string(members[i].ID)
		cfg.Database.Rhiza.ClusterID = cluster
		cfg.Database.Rhiza.PeerAddr = addresses[i]
		cfg.Database.Rhiza.Members = members
		cfg.Database.Rhiza.PeerToken = tokens[i]
		cfg.Database.Rhiza.AdminToken = strings.Repeat("s", 40)
		cfg.Database.Rhiza.DataDir = cfg.Database.DataDir
		db, err := rhiza.Open(ctx, cfg.Database.Rhiza)
		if err != nil {
			t.Fatal(err)
		}
		stores[i] = &Store{db: db, cfg: cfg}
	}
	for _, store := range stores {
		if err := store.waitForReady(ctx, false); err != nil {
			t.Fatal(err)
		}
	}
	if err := stores[0].EnsureBootstrapData(ctx); err != nil {
		t.Fatal(err)
	}
	bootstrapACK := time.Now()
	server := httptest.NewServer(stores[0].RuntimeHandler())
	defer server.Close()
	public := make([]rhiza.ReplicaMember, 3)
	for i, member := range members {
		var err error
		public[i], err = rhiza.NewReplicaMember(cluster, member)
		if err != nil {
			t.Fatal(err)
		}
	}
	cfg := stores[0].cfg
	cfg.Database.DataDir = t.TempDir()
	cfg.Database.LocalNodeRole = "learner"
	cfg.Database.RemoteNodes = []string{server.URL}
	cfg.Database.Rhiza.PeerToken = ""
	cfg.Database.Replica = rhiza.ReplicaConfig{ClusterID: cluster, ReplicaID: "passive", AdminToken: cfg.Database.Rhiza.AdminToken, Members: public, SyncInterval: time.Hour}
	learner, err := OpenStore(ctx, cfg)
	if err != nil {
		t.Fatal(err)
	}
	defer func() {
		if err := learner.Close(); err != nil {
			t.Error("owned learner cleanup failed")
		}
	}()
	svc := NewService(cfg, learner)
	check := func(readCtx context.Context) (bool, error) {
		return localReplicaRead(readCtx, svc, func(scoped context.Context) (bool, error) {
			decisions, e := learner.EvaluateUserActions(scoped, []UserActionCheck{{UserID: "conalog-grant", OrganizationID: "conalog-grant", ProviderID: "grant", ActionID: "organization.group.manage", ResourceType: "organization", ResourceID: "conalog-grant", Consistency: ReadStrong}})
			if e != nil {
				return false, e
			}
			if len(decisions) != 1 {
				return false, fmt.Errorf("decision count mismatch")
			}
			return decisions[0].Allowed, nil
		})
	}
	if allowed, err := check(ctx); err != nil || !allowed {
		t.Fatal("bootstrap owner allow failed")
	}
	t.Logf("bootstrap ACK -> first checked learner allow: %s (includes learner setup; single sample, not benchmark/SLO)", time.Since(bootstrapACK))
	if _, err := learner.Exec(ctx, "DELETE FROM users"); err == nil {
		t.Fatal("passive learner accepted mutation")
	}
	now := nowString()
	if err = stores[1].Transaction(ctx, []Statement{
		{SQL: "INSERT INTO users(id,display_name,active,created_at) VALUES('ha-owner','HA owner',1,?)", Args: []any{now}},
		{SQL: "INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) VALUES('ha-membership','conalog-grant','ha-owner','owner','active',?,?)", Args: []any{now, now}},
		{SQL: "UPDATE organization_memberships SET membership_role='member',updated_at=? WHERE organization_id='conalog-grant' AND user_id='conalog-grant' AND membership_role='owner'", Args: []any{now}},
	}); err != nil {
		t.Fatal(err)
	}
	revokeACK := time.Now()
	for _, voter := range stores {
		rows, e := voter.Query(ctx, ReadStrong, "SELECT membership_role FROM organization_memberships WHERE organization_id='conalog-grant' AND user_id='conalog-grant'")
		if e != nil || len(rows) != 1 || rowString(rows[0], "membership_role") != "member" {
			t.Fatal("strong policy propagation failed")
		}
	}
	if allowed, e := check(ctx); e != nil || allowed {
		t.Fatal("learner did not observe revocation")
	}
	t.Logf("revoke ACK -> first checked learner deny: %s (includes three strong voter reads; single sample, not benchmark/SLO)", time.Since(revokeACK))
	server.Close()
	if _, err = check(ctx); ErrorStatus(err) != 503 {
		t.Fatal("lost read-fence transport did not fail closed")
	}
	t.Log("direct 3-voter BeforeAck + passive learner: allow, readonly, cross-voter propagation, revoke, fence-loss failclosed; in-process with local S3 emulator only")
}

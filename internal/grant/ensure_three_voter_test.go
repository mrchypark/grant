package grant

import (
	"context"
	"net"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/mrchypark/rhiza"
	rhizanode "github.com/mrchypark/rhiza/pkg/node"
)

// Same embedded QUIC setup as TestPartitionFeedWatchTablesWakesFollowerVoter.
func openRegistrationVoters(t *testing.T, ctx context.Context) []*Store {
	t.Helper()
	dirs := make([]string, 3)
	ids := make([]rhiza.NodeID, 3)
	for i := range dirs {
		dirs[i] = t.TempDir()
		id, err := rhizanode.PreparePersistentVoter(dirs[i])
		if err != nil {
			t.Fatalf("PreparePersistentVoter %d: %v", i, err)
		}
		ids[i] = id
	}
	cluster, err := rhizanode.PersistentClusterID(ids)
	if err != nil {
		t.Fatalf("PersistentClusterID: %v", err)
	}
	addrs := make([]string, 3)
	for i := range addrs {
		udp, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			t.Fatal(err)
		}
		addrs[i] = udp.LocalAddr().String()
		_ = udp.Close()
	}
	tokens := []string{strings.Repeat("a", 40), strings.Repeat("b", 40), strings.Repeat("c", 40)}
	members := make([]rhiza.Member, 3)
	for i := range members {
		id := ids[i]
		members[i] = rhiza.Member{
			ID:          id,
			PeerURL:     "quic://" + addrs[i],
			PublicKey:   rhiza.PeerPublicKey(cluster, string(id), tokens[i]),
			WALIdentity: string(id),
		}
	}
	stores := make([]*Store, 3)
	openErrs := make([]error, 3)
	var wg sync.WaitGroup
	for i := range stores {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			cfg := Config{
				Database: DatabaseConfig{
					DataDir:                dirs[i],
					NodeID:                 string(members[i].ID),
					ClusterID:              cluster,
					RuntimeMode:            "embedded",
					LocalNodeRole:          "voter",
					DefaultReadConsistency: ReadStrong,
					Rhiza: rhiza.Config{
						ClusterID:  cluster,
						NodeID:     string(members[i].ID),
						PeerAddr:   addrs[i],
						PeerToken:  tokens[i],
						AdminToken: strings.Repeat("z", 40),
						Members:    members,
					},
				},
			}
			stores[i], openErrs[i] = OpenStore(ctx, cfg)
		}(i)
	}
	wg.Wait()
	for _, st := range stores {
		if st != nil {
			t.Cleanup(func() {
				if err := st.Close(); err != nil {
					t.Errorf("close voter: %v", err)
				}
			})
		}
	}
	for i, err := range openErrs {
		if err != nil {
			t.Fatalf("open voter %d: %v", i, err)
		}
	}
	return stores
}

func TestEnsureCurrentUserThreeVoters(t *testing.T) {
	t.Run("coldJWKS", func(t *testing.T) { checkThreeVoterRegistration(t, false) })
	t.Run("warmJWKS", func(t *testing.T) { checkThreeVoterRegistration(t, true) })
}

func checkThreeVoterRegistration(t *testing.T, warm bool) {
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()
	stores := openRegistrationVoters(t, ctx)
	if err := stores[0].EnsureBootstrapData(ctx); err != nil {
		t.Fatal(err)
	}
	j := newTestJWKS(t, "https://grant.example.test/")
	token := "Bearer " + j.sign(t, "parallel-sub", "login", time.Now().Add(time.Hour))
	services := make([]*Service, len(stores))
	for i, st := range stores {
		cfg := st.cfg
		cfg.Auth = AuthConfig{JWT: JWTConfig{JWKSURL: j.server.URL, Issuer: j.issuer, Audience: j.aud}}
		services[i] = NewService(cfg, st)
		services[i].client = j.server.Client()
		if warm {
			if _, err := services[i].jwksIdentity(ctx, token); err != nil {
				t.Fatal(err)
			}
		}
	}

	var id string
	for _, revoked := range []bool{false, true} {
		if revoked {
			if _, err := stores[1].SetUserActive(ctx, id, false); err != nil {
				t.Fatal(err)
			}
		}
		var ids [12]string
		var errs [12]error
		var ready, done sync.WaitGroup
		start := make(chan struct{})
		ready.Add(len(ids))
		for i := range ids {
			done.Go(func() {
				ready.Done()
				<-start
				u, err := services[i%len(services)].EnsureCurrentUser(ctx, token)
				errs[i] = err
				if err == nil {
					ids[i] = u.UserID
				}
			})
		}
		ready.Wait()
		close(start)
		done.Wait()
		if !revoked {
			for _, candidate := range ids {
				if candidate != "" {
					id = candidate
					break
				}
			}
		}
		for i, err := range errs {
			if revoked {
				if err == nil || ErrorStatus(err) != 403 {
					t.Errorf("revoked voter %d call %d: want 403, got %v", i%3, i, err)
				}
			} else if err != nil || id == "" || ids[i] != id {
				t.Errorf("voter %d call %d: missing or divergent ID, err=%v", i%3, i, err)
			}
		}
		for i, st := range stores {
			// Only the fixture owner may exist without an external identity.
			users, err := st.Query(ctx, ReadStrong, "SELECT id FROM users WHERE id <> 'conalog-grant'")
			if err != nil || len(users) != 1 || users[0]["id"] != id {
				t.Errorf("voter %d: expected one non-bootstrap user matching registration; rows=%d err=%v", i, len(users), err)
			}
			links, err := st.Query(ctx, ReadStrong, "SELECT user_id, external_user_id FROM user_identities")
			if err != nil || len(links) != 1 || links[0]["user_id"] != id || links[0]["external_user_id"] != "parallel-sub" {
				t.Errorf("voter %d: expected one matching identity; rows=%d err=%v", i, len(links), err)
			}
			u, err := st.GetUserWithConsistency(ctx, id, ReadStrong)
			if err != nil || u.Active == revoked {
				t.Errorf("voter %d: revoked=%t active=%t err=%v", i, revoked, u.Active, err)
			}
		}
		if !revoked && id != "" {
			checkRegistrationRevocation(t, ctx, services, id, token)
		}
		if id == "" {
			t.FailNow()
		}
	}
}

// Remove only the binding: the authenticated user must remain active.
func checkRegistrationRevocation(t *testing.T, ctx context.Context, services []*Service, id, token string) {
	t.Helper()
	const org = "conalog-grant"
	const action = "organization.profile.read"
	s := services[0]
	if _, err := s.EnrollOrganizationMemberAuthorized(ctx, org, org, id); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateRoleAuthorized(ctx, org, org, CreateRoleInput{ID: "reader", Code: "reader", Name: "Reader"}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.ReplaceRoleActionsAuthorized(ctx, org, org, "reader", []string{action}); err != nil {
		t.Fatal(err)
	}
	if _, err := s.CreateRoleBindingAuthorized(ctx, org, org, CreateRoleBindingInput{ID: "direct", SubjectType: "user", SubjectID: id, SubjectOrganizationID: org, ProviderID: "grant", ResourceType: "organization", ResourceID: org, RoleID: "reader", State: "active"}); err != nil {
		t.Fatal(err)
	}
	for _, want := range []bool{true, false} {
		if !want {
			if err := services[2].DeleteRoleBindingAuthorized(ctx, org, org, "direct"); err != nil {
				t.Fatal(err)
			}
		}
		for i, svc := range services {
			u, err := svc.EnsureCurrentUser(ctx, token)
			if err != nil || u.UserID != id {
				t.Fatalf("voter %d active identity changed: %v", i, err)
			}
			d, err := svc.CheckAuthorization(ctx, AuthorizationSubject{SubjectType: "user", ID: u.UserID, OrganizationID: org}, action, AuthorizationResource{ProviderID: "grant", ResourceType: "organization", ID: org}, ReadStrong)
			if err != nil || d.Allowed != want {
				t.Fatalf("voter %d allowed=%v want=%v err=%v", i, d.Allowed, want, err)
			}
		}
	}
}

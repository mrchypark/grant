package main

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"sync"
	"testing"
	"time"

	pdppb "github.com/mrchypark/grant/api/pdp/v1"
	"github.com/mrchypark/grant/internal/api"
	"github.com/mrchypark/grant/internal/grant"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials/insecure"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/test/bufconn"
)

func checkDisconnectedBatch(t *testing.T, p *grant.PartitionPDP, key, bearer string) {
	listener := bufconn.Listen(256 << 10)
	server := grpc.NewServer()
	api.RegisterPDPGRPCWithService(server, p, key)
	done := make(chan struct{})
	go func() { defer close(done); _ = server.Serve(listener) }()
	defer func() { server.Stop(); listener.Close(); <-done }()
	conn, err := grpc.NewClient("passthrough:///partition", grpc.WithTransportCredentials(insecure.NewCredentials()), grpc.WithContextDialer(func(ctx context.Context, _ string) (net.Conn, error) { return listener.DialContext(ctx) }))
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	client := pdppb.NewPolicyDecisionPointClient(conn)
	ctx, cancel := context.WithTimeout(t.Context(), 10*time.Second)
	defer cancel()
	ctx = metadata.AppendToOutgoingContext(ctx, "x-grant-app-auth-key", key, "authorization", bearer, "x-organization-id", "org-1")
	checks := make([]map[string]any, 500)
	for i := range checks {
		id := fmt.Sprintf("missing-%d", i)
		if i == 0 {
			id = "obj-a"
		}
		checks[i] = map[string]any{"action": "files.object.write", "resource": map[string]string{"provider": "files", "type": "object", "id": id}}
	}
	body, err := json.Marshal(map[string]any{"checks": checks})
	if err != nil {
		t.Fatal(err)
	}
	var wg sync.WaitGroup
	for range 15 {
		wg.Go(func() {
			out, err := client.BatchCheckProviderUser(ctx, &pdppb.ProviderUserBatchRequest{ProviderId: "files", ChecksJson: body})
			if err != nil {
				t.Errorf("batch RPC failed: %v", err)
				return
			}
			var got grant.UserBatchCheckResult
			if err := json.Unmarshal(out.DecisionJson, &got); err != nil || len(got.Results) != len(checks) {
				t.Errorf("results=%d err=%v", len(got.Results), err)
				return
			}
			for i, result := range got.Results {
				if result.Allowed != (i == 0) {
					t.Errorf("incorrect decision %d", i)
					return
				}
			}
		})
	}
	wg.Wait()
}

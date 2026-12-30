package api

import (
	"context"
	"encoding/json"
	"errors"
	"strings"
	"sync"
	"testing"
	"time"

	pdppb "github.com/mrchypark/grant/api/pdp/v1"
	"github.com/mrchypark/grant/internal/grant"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/metadata"
	"google.golang.org/grpc/status"
)

type metricBatchService struct {
	PDPService
	err    error
	cancel context.CancelFunc
}

func (s metricBatchService) UserBatchCheck(context.Context, string, string, string, []grant.ApplicationAuthorizationCheck) (grant.UserBatchCheckResult, error) {
	if s.cancel != nil {
		s.cancel()
	}
	return grant.UserBatchCheckResult{PEPPolicyRevision: 1, Results: []grant.AuthorizationDecision{{Allowed: false}}}, s.err
}

func TestPDPBatchMetricsReturns(t *testing.T) {
	before := BatchCheckProviderUserMetrics()
	ctx := metadata.NewIncomingContext(t.Context(), metadata.Pairs("x-grant-app-auth-key", "private-key", "authorization", "Bearer private-token", "x-organization-id", "private-org"))
	expired, stop := context.WithDeadline(ctx, time.Now().Add(-time.Second))
	defer stop()
	canceled, cancel := context.WithCancel(ctx)
	cancel()
	interrupted, interrupt := context.WithCancel(ctx)
	defer interrupt()
	req := &pdppb.ProviderUserBatchRequest{ProviderId: "private-provider", ChecksJson: []byte(`{"checks":[{"action":"read","resource":{"type":"row","provider":"private-provider","id":"private-record"}}]}`)}
	failed := failure(503, "unavailable: partition projection is stale")
	for _, tc := range []struct {
		ctx     context.Context
		service metricBatchService
		want    codes.Code
	}{
		{ctx, metricBatchService{}, codes.OK},
		{ctx, metricBatchService{err: failed}, codes.Unavailable},
		{ctx, metricBatchService{err: failure(503, "unavailable: partition projection changed during evaluation")}, codes.Unavailable},
		{ctx, metricBatchService{err: failure(503, "unavailable: identity projection lookup failed")}, codes.Unavailable},
		{ctx, metricBatchService{err: failure(503, "unavailable: membership projection lookup failed")}, codes.Unavailable},
		{ctx, metricBatchService{err: failure(503, "unavailable: partition projection is stale private-field")}, codes.Unavailable},
		{ctx, metricBatchService{err: errors.New("unavailable: private-details")}, codes.Unavailable},
		{interrupted, metricBatchService{err: failed, cancel: interrupt}, codes.Canceled},
		{expired, metricBatchService{}, codes.DeadlineExceeded},
		{canceled, metricBatchService{}, codes.Canceled},
		{t.Context(), metricBatchService{}, codes.Unauthenticated},
	} {
		s := &pdpGRPC{service: tc.service, appAuthKey: "private-key"}
		reply, err := s.BatchCheckProviderUser(tc.ctx, req)
		if status.Code(err) != tc.want || (reply != nil) != (tc.want == codes.OK) {
			t.Fatalf("want %v got %v", tc.want, status.Code(err))
		}
		if tc.want == codes.Unavailable && status.Convert(err).Message() != "Unavailable" {
			t.Fatal("public error changed")
		}
	}
	after := BatchCheckProviderUserMetrics()
	for key, want := range map[string]uint64{"entered": 11, "completed": 11, "evaluationStarted": 8, "canceledAtEntry": 1, "deadlineAtEntry": 1} {
		if delta := after[key].(uint64) - before[key].(uint64); delta != want {
			t.Errorf("%s delta %d want %d", key, delta, want)
		}
	}
	for section, expected := range map[string]map[string]uint64{
		"outcomes":          {"OK": 1, "Unavailable": 6, "Canceled": 2, "DeadlineExceeded": 1, "Unauthenticated": 1},
		"unavailableCauses": {"projection_stale": 1, "projection_changed": 1, "identity_lookup": 1, "membership_lookup": 1, "other": 2},
	} {
		for k, want := range expected {
			if delta := after[section].(map[string]uint64)[k] - before[section].(map[string]uint64)[k]; delta != want {
				t.Errorf("%s delta %d want %d", k, delta, want)
			}
		}
	}
	raw, err := json.Marshal(after)
	if err != nil || strings.Contains(string(raw), "private-") || strings.Contains(string(raw), "unavailable:") {
		t.Fatal("snapshot exposed private data")
	}
}

func TestPDPBatchMetricsConcurrent(t *testing.T) {
	c := newBatchCounters()
	ctx := t.Context()
	err := failure(503, "unavailable: batch authorization projection query failed")
	rpcErr := pdpStatus(err)
	var wg sync.WaitGroup
	for range 10 {
		wg.Go(func() {
			for range 100 {
				c.enter(ctx)
				c.finish(false, rpcErr, err)
			}
		})
	}
	for range 10 {
		_ = c.snapshot()
	}
	wg.Wait()
	result := c.snapshot()
	if result["completed"] != uint64(1000) || result["unavailableCauses"].(map[string]uint64)["batch_query"] != 1000 {
		t.Fatal("lost concurrent updates")
	}
	if allocs := testing.AllocsPerRun(100, func() { c.enter(ctx); c.evaluating.Add(1); c.finish(true, nil, nil) }); allocs != 0 {
		t.Fatalf("successful telemetry allocated %f times", allocs)
	}
}

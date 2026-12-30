package api

import (
	"context"
	"crypto/rand"
	"errors"
	"sync/atomic"

	"github.com/mrchypark/grant/internal/grant"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Only fixed labels leave this process. Match typed, exact domain errors
// before their details are erased by pdpStatus. Never label by error text.
var batchUnavailableLabels = map[string]string{
	"unavailable: partition projection changed during evaluation": "projection_changed",
	"unavailable: partition evaluation interrupted":               "evaluation_interrupted",
	"unavailable: partition PDP is not initialized":               "pdp_not_initialized",
	"unavailable: partition projection is stale":                  "projection_stale",
	"unavailable: PEP client ID is not configured":                "pep_not_configured",
	"unavailable: PEP client lookup failed":                       "pep_lookup",
	"unavailable: invalid PEP policy revision":                    "pep_revision",
	"unavailable: identity projection lookup failed":              "identity_lookup",
	"unavailable: invalid identity projection payload":            "identity_payload",
	"unavailable: membership projection lookup failed":            "membership_lookup",
	"unavailable: batch authorization projection query failed":    "batch_query",
	"incomplete provider user authorization result":               "incomplete_result",
	"JWT JWKS verifier is not configured":                         "jwks",
	"unavailable: jwks verifier configuration mismatch":           "jwks",
	"unavailable: jwks refresh in backoff":                        "jwks",
	"unavailable: jwks expired during refresh":                    "jwks",
	"unavailable: invalid jwks request":                           "jwks",
	"unavailable: jwks endpoint is unavailable":                   "jwks",
	"unavailable: jwks endpoint returned error":                   "jwks",
	"unavailable: jwks response is too large":                     "jwks",
	"unavailable: jwks response was invalid":                      "jwks",
}

type batchCounters struct {
	epoch                                                 string
	entered, evaluating, canceledAtEntry, deadlineAtEntry atomic.Uint64
	outcomes                                              [codes.Unauthenticated + 1]atomic.Uint64
	causes                                                map[string]*atomic.Uint64
}

func newBatchCounters() *batchCounters {
	c := &batchCounters{epoch: rand.Text(), causes: map[string]*atomic.Uint64{"other": {}}}
	for _, label := range batchUnavailableLabels {
		c.causes[label] = new(atomic.Uint64)
	}
	return c
}

var batchMetrics = newBatchCounters()

func (c *batchCounters) enter(ctx context.Context) {
	c.entered.Add(1)
	switch ctx.Err() {
	case context.Canceled:
		c.canceledAtEntry.Add(1)
	case context.DeadlineExceeded:
		c.deadlineAtEntry.Add(1)
	}
}

// Count the handler return, not a prediction about delivery to the client.
// A context error may supersede a domain failure in pdpEncode.
func (c *batchCounters) finish(hasReply bool, rpcErr, serviceErr error) {
	if rpcErr == nil && !hasReply {
		return
	} // panic: no normal completion
	code := status.Code(rpcErr)
	if code == codes.Unavailable {
		label := "other"
		var domain *grant.Error
		if errors.As(serviceErr, &domain) && domain.Status == 503 {
			if known := batchUnavailableLabels[domain.Message]; known != "" {
				label = known
			}
		}
		c.causes[label].Add(1)
		return
	}
	if code > codes.Unauthenticated {
		code = codes.Unknown
	}
	c.outcomes[code].Add(1)
}

// BatchCheckProviderUserMetrics returns process totals, not a reset-on-read
// interval. Live reads can straddle concurrent calls; compare drained samples.
func BatchCheckProviderUserMetrics() map[string]any {
	return batchMetrics.snapshot()
}

func (c *batchCounters) snapshot() map[string]any {
	causes := make(map[string]uint64, len(c.causes))
	counts := make(map[string]uint64, len(c.outcomes))
	var completed, unavailable uint64
	for label, n := range c.causes {
		causes[label] = n.Load()
		unavailable += causes[label]
	}
	for i := range c.outcomes {
		code := codes.Code(i)
		n := c.outcomes[i].Load()
		if code == codes.Unavailable {
			n = unavailable
		}
		counts[code.String()] = n
		completed += n
	}
	return map[string]any{
		"epoch": c.epoch, "entered": c.entered.Load(), "evaluationStarted": c.evaluating.Load(), "completed": completed,
		"canceledAtEntry": c.canceledAtEntry.Load(), "deadlineAtEntry": c.deadlineAtEntry.Load(),
		"outcomes": counts, "unavailableCauses": causes,
	}
}

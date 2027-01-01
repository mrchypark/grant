package grant

import (
	"context"
	"time"
)

// Only RunRefresh emits these records, with GRANT_PARTITION_TIMING=1.
// A refresh may fail before receiving any snapshot. Leave slot and rows
// zero rather than attributing an attempt to the last published revision.
func recordLearnerSyncStart(ctx context.Context, provider string, start time.Time) {
	deadline, _ := ctx.Deadline() // RunRefresh always supplies a timeout.
	partitionTimings().offer(partitionTimingRecord{
		Stage: "learner_sync_start", Provider: provider,
		AtNS: start.UnixNano(), DeadlineNS: deadline.UnixNano(),
	})
}

// RetryDelayNS is scheduled jittered backoff, not observed downtime.
// learner_retry measures the actual gap from failure to the next attempt.
func recordLearnerSyncFailure(ctx context.Context, provider string, start, end time.Time, delay time.Duration, reason string) {
	deadline, _ := ctx.Deadline()
	partitionTimings().offer(partitionTimingRecord{
		Stage: "learner_sync_failed", Provider: provider,
		AtNS: end.UnixNano(), ElapsedNS: end.Sub(start).Nanoseconds(),
		DeadlineNS: deadline.UnixNano(), RetryDelayNS: delay.Nanoseconds(), Reason: reason,
	})
}

// Inspect the context before releasing its timer: cancel would otherwise
// turn ordinary source failures into apparent cancellations.
func learnerSyncFailureReason(ctxErr, err error) string {
	if ctxErr != nil {
		return snapshotFailureReason(ctxErr, "sync_failed")
	}
	return snapshotFailureReason(err, "sync_failed")
}

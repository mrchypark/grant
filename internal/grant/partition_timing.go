package grant

import (
	"context"
	"encoding/json"
	"io"
	"os"
	"sync"
	"sync/atomic"
	"time"
)

type partitionTimingRecord struct {
	Stage     string `json:"stage"`
	Provider  string `json:"provider"`
	Slot      uint64 `json:"slot"`
	AtNS      int64  `json:"at_ns"`
	ElapsedNS int64  `json:"elapsed_ns"`
	Rows      int    `json:"rows"`
}

type timingItem struct {
	record  partitionTimingRecord
	barrier chan struct{}
}

type partitionTimingSink struct {
	queue                         chan timingItem
	out                           io.Writer
	running                       atomic.Bool
	written, dropped, writeErrors atomic.Uint64
}

var partitionTimings = sync.OnceValue(func() *partitionTimingSink {
	return &partitionTimingSink{queue: make(chan timingItem, 1024), out: os.Stderr}
})

// Only stage labels, provider IDs and measurements belong in timing logs.
func partitionTiming(stage, provider string, slot uint64, start time.Time, rows int) {
	partitionTimingAt(stage, provider, slot, start, time.Time{}, rows)
}

// No serialization, I/O or waiting on the producer path. A zero end
// captures the current time only when instrumentation is enabled.
func partitionTimingAt(stage, provider string, slot uint64, start, end time.Time, rows int) {
	if os.Getenv("GRANT_PARTITION_TIMING") != "1" {
		return
	}
	if end.IsZero() {
		end = time.Now()
	}
	partitionTimings().offer(partitionTimingRecord{stage, provider, slot, end.UnixNano(), end.Sub(start).Nanoseconds(), rows})
}

func (s *partitionTimingSink) offer(record partitionTimingRecord) {
	select {
	case s.queue <- timingItem{record: record}:
		s.start()
	default:
		s.dropped.Add(1)
	}
}

func (s *partitionTimingSink) start() {
	if !s.running.Load() && s.running.CompareAndSwap(false, true) {
		go s.drain()
	}
}

func (s *partitionTimingSink) drain() {
	for {
		select {
		case item := <-s.queue:
			if item.barrier != nil {
				close(item.barrier)
				continue
			}
			data, err := json.Marshal(item.record)
			if err == nil {
				line := append([]byte("grant_partition_timing "), data...)
				line = append(line, '\n')
				n, writeErr := s.out.Write(line)
				if writeErr == nil && n == len(line) {
					s.written.Add(1)
					continue
				}
			}
			s.writeErrors.Add(1)
		default:
			// Transfer ownership before rechecking: an enqueue racing this
			// transition either starts a worker or is picked up here.
			s.running.Store(false)
			if len(s.queue) == 0 || !s.running.CompareAndSwap(false, true) {
				return
			}
		}
	}
}

// Tests only: wait for prior accepted records, never from a request path.
func flushPartitionTiming(ctx context.Context) error { return partitionTimings().flush(ctx) }

func (s *partitionTimingSink) flush(ctx context.Context) error {
	done := make(chan struct{})
	select {
	case s.queue <- timingItem{barrier: done}:
		s.start()
	case <-ctx.Done():
		return ctx.Err()
	}
	select {
	case <-done:
		return nil
	case <-ctx.Done():
		return ctx.Err()
	}
}

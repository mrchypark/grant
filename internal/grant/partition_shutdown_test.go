package grant

import "testing"

func TestPartitionShutdownBeforeFirstDirty(t *testing.T) {
	s := &Store{}
	s.stopPartitionReconciler()
	defer s.stopPartitionReconciler()
	s.markPartitionDirty("", true)
	assertPartitionStopped(t, s)
}

func TestPartitionShutdownConcurrentFirstDirty(t *testing.T) {
	s := &Store{}
	defer s.stopPartitionReconciler()
	done := make(chan struct{})
	go func() {
		defer close(done)
		s.markPartitionDirty("", true)
	}()
	s.stopPartitionReconciler()
	<-done
	assertPartitionStopped(t, s)
}

func assertPartitionStopped(t *testing.T, s *Store) {
	t.Helper()
	tracker := s.dirtyTrackerFor()
	tracker.mu.Lock()
	defer tracker.mu.Unlock()
	if !tracker.closed || tracker.reconciling {
		t.Fatalf("closed=%t reconciling=%t", tracker.closed, tracker.reconciling)
	}
}

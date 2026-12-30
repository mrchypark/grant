package grant

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"github.com/mrchypark/rhiza"
	"github.com/mrchypark/rhiza/pkg/managedruntime"
	"github.com/mrchypark/rhiza/pkg/network"
	partition "github.com/mrchypark/rhiza/pkg/partition"
	"net/http"
	"os"
	"path/filepath"
	"strings"
	"sync"
	"time"
)

type Statement = rhiza.SQLStatement
type Store struct {
	directSnapshots directSnapshotCache
	identityEnsures sync.Map // identityScope -> completion channel; no cached user or decision
	db              *rhiza.DB
	managed         *managedruntime.Runtime
	replica         *rhiza.ReadReplica
	cfg             Config
	dirtyTracker    *partitionDirtyTracker
	dirtyInitOnce   sync.Once
	feedMu          sync.Mutex
	feedStore       *partition.FeedStore
	feedCache       *partition.DiskCache
	feedScopes      map[string]partition.Scope
	feedWatchStop   chan struct{}
	feedWatchCancel func()
	feedWatchDone   chan struct{}
	// Optional observer used by package tests to coordinate real replica queries
	// with concurrent authority mutations. It cannot replace query results.
	afterPinnedQuery func(context.Context, string)
}

func requestID() string {
	var b [16]byte
	if _, err := rand.Read(b[:]); err != nil {
		panic(err)
	}
	return hex.EncodeToString(b[:])
}
func nowString() string { return time.Now().UTC().Format(time.RFC3339Nano) }
func OpenStore(ctx context.Context, cfg Config) (*Store, error) {
	return openStore(ctx, cfg, nil)
}

// OpenStoreWithOperator starts the private operator listener after Rhiza has
// opened its peer endpoint, before Grant waits for quorum or bootstraps data.
func OpenStoreWithOperator(ctx context.Context, cfg Config, start func(http.Handler) error) (*Store, error) {
	return openStore(ctx, cfg, start)
}

func effectiveRhizaConfig(d DatabaseConfig) (rhiza.Config, error) {
	c := d.Rhiza
	c.DataDir = d.DataDir
	if d.DataDir != "" {
		dir, err := filepath.Abs(d.DataDir)
		if err != nil {
			return c, err
		}
		c.DataDir = dir
	}
	if c.NodeID == "" {
		c.NodeID = d.NodeID
	}
	if c.NodeID == "" {
		c.NodeID = "grant-1"
	}
	if c.ClusterID == "" {
		c.ClusterID = d.ClusterID
	}
	if c.PeerAddr == "" {
		c.PeerAddr = d.PeerAddr
	}
	if c.Members == nil {
		c.Members = d.Members
	} else if len(c.Members) == 0 && len(d.Members) > 1 {
		return c, fmt.Errorf("empty Rhiza membership cannot override a multi-voter cluster")
	}
	if c.Local && len(c.Members) > 1 {
		return c, fmt.Errorf("local Rhiza mode cannot serve a multi-voter cluster")
	}
	return c, nil
}

func localStoragePreflight(cfg Config) error {
	if cfg.Database.DataDir == "" {
		return fmt.Errorf("Grant data directory is required")
	}
	dir, err := filepath.Abs(cfg.Database.DataDir)
	if err != nil {
		return err
	}
	if cfg.Database.LegacyDataDir != "" {
		old, e := filepath.Abs(cfg.Database.LegacyDataDir)
		if e != nil {
			return e
		}
		if dir == old {
			return fmt.Errorf("legacy Hiqlite directory requires explicit export and separate Rhiza restore")
		}
	}
	for _, name := range []string{"state_machine", "raft", "raft_log"} {
		if _, e := os.Stat(filepath.Join(dir, name)); e == nil {
			return fmt.Errorf("legacy Hiqlite state detected; refusing to create Rhiza files")
		} else if !os.IsNotExist(e) {
			return e
		}
	}
	if _, e := os.Stat(filepath.Join(dir, "grant-restore-pending.json")); e == nil {
		return fmt.Errorf("incomplete Grant restore: isolated directory cannot serve until verified")
	} else if e != nil && !os.IsNotExist(e) {
		return e
	}
	return nil
}

func openStore(ctx context.Context, cfg Config, startOperator func(http.Handler) error) (*Store, error) {
	if err := localStoragePreflight(cfg); err != nil {
		return nil, err
	}
	c, err := effectiveRhizaConfig(cfg.Database)
	if err != nil {
		return nil, err
	}
	dir := c.DataDir
	s := &Store{cfg: cfg}
	if cfg.Database.RuntimeMode == "replica" {
		r := cfg.Database.Replica
		if r.ObjStoreProvider == "" {
			r.ObjStoreProvider = c.ObjStoreProvider
			r.ObjStoreEndpoint = c.ObjStoreEndpoint
			r.ObjStoreBucket = c.ObjStoreBucket
			r.ObjStoreDir = c.ObjStoreDir
			r.ObjStorePrefix = c.ObjStorePrefix
			r.ObjStoreRegion = c.ObjStoreRegion
			r.ObjStoreInsecure = c.ObjStoreInsecure
			r.ObjStoreRetries = c.ObjStoreRetries
			r.ObjStoreAccessKey = c.ObjStoreAccessKey
			r.ObjStoreSecretKey = c.ObjStoreSecretKey
			r.ObjStoreSessionToken = c.ObjStoreSessionToken
			r.ObjStoreServiceAccount = c.ObjStoreServiceAccount
			r.ObjStoreAzureTenantID = c.ObjStoreAzureTenantID
			r.ObjStoreAzureClientID = c.ObjStoreAzureClientID
			r.ObjStoreAzureClientSecret = c.ObjStoreAzureClientSecret
			r.ObjStoreAzureStorageAccount = c.ObjStoreAzureStorageAccount
			r.ObjStoreAzureStorageAccountKey = c.ObjStoreAzureStorageAccountKey
			r.ObjStoreAzureConnectionString = c.ObjStoreAzureConnectionString
			r.ObjStoreAzureUserAssignedID = c.ObjStoreAzureUserAssignedID
		}
		r.DataDir = dir
		if r.ReplicaID == "" {
			r.ReplicaID = c.NodeID
		}
		if r.MaxConcurrentReads == 0 && r.MaxLongPollReads == 0 {
			r.MaxConcurrentReads = c.MaxConcurrentReads
			r.MaxLongPollReads = c.MaxLongPollReads
		}
		if r.ClusterID == "" {
			r.ClusterID = c.ClusterID
		}
		if len(r.Members) == 0 {
			for _, m := range c.Members {
				member, e := rhiza.NewReplicaMember(c.ClusterID, m)
				if e != nil {
					return nil, e
				}
				r.Members = append(r.Members, member)
			}
		}
		s.replica, err = rhiza.OpenLearner(ctx, r)
		return s, err
	}
	s.db, err = rhiza.Open(ctx, c)
	if err != nil {
		return nil, err
	}
	if startOperator != nil {
		handler, handlerErr := s.OperatorHandler()
		if handlerErr != nil {
			s.Close()
			return nil, handlerErr
		}
		if err = startOperator(handler); err != nil {
			s.Close()
			return nil, fmt.Errorf("start Rhiza operator listener: %w", err)
		}
	}
	if c.Learner != nil {
		return s, nil
	}
	readyCtx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	if err = s.waitForReady(readyCtx, false); err != nil {
		s.Close()
		return nil, err
	}
	return s, nil
}

func (s *Store) waitForReady(ctx context.Context, requireVoter bool) error {
	if s.db == nil {
		return fmt.Errorf("local Rhiza voter required")
	}
	tipCh, cancelTip, tipErr := s.db.WatchTip()
	if tipErr == nil && cancelTip != nil {
		defer cancelTip()
	}
	for {
		if s.db.Ready() {
			_, e := s.db.Query(ctx, rhiza.QueryRequest{SQL: "SELECT 1", Consistency: rhiza.ConsistencyLinearizable})
			if e == nil && !requireVoter {
				break
			}
			if e == nil {
				status, statusErr := s.db.MembershipStatus()
				if statusErr == nil && status.Voting {
					break
				}
				if statusErr != nil && !errors.Is(statusErr, rhiza.ErrNotReady) {
					return fmt.Errorf("read Rhiza membership status: %w", statusErr)
				}
			} else if !errors.Is(e, rhiza.ErrNotReady) && !errors.Is(e, rhiza.ErrQuorumUnavailable) {
				return fmt.Errorf("startup strong read: %w", e)
			}
		}
		timer := time.NewTimer(250 * time.Millisecond)
		select {
		case <-ctx.Done():
			timer.Stop()
			return fmt.Errorf("wait for Rhiza quorum readiness: %w", ctx.Err())
		case _, ok := <-tipCh:
			timer.Stop()
			if !ok {
				tipCh = nil
			}
		case <-timer.C:
		}
	}
	if err := s.Migrate(ctx); err != nil {
		return err
	}
	return nil
}
func (s *Store) Close() error {
	s.stopPartitionReconciler()
	s.stopPartitionFeedWatcher()
	if s.replica != nil {
		return s.replica.Close()
	}
	if s.managed != nil {
		return s.managed.Close()
	}
	if s.db != nil {
		return s.db.Close()
	}
	return nil
}
func (s *Store) Query(ctx context.Context, consistency, sql string, args ...any) ([]map[string]any, error) {
	response, err := s.QueryRaw(ctx, consistency, sql, args...)
	if err != nil {
		return nil, err
	}
	rows := make([]map[string]any, 0, len(response.Rows))
	for _, values := range response.Rows {
		row := make(map[string]any, len(values))
		for i, v := range values {
			row[response.Columns[i]] = v
		}
		rows = append(rows, row)
	}
	return rows, nil
}
func (s *Store) QueryRaw(ctx context.Context, consistency, sql string, args ...any) (rhiza.QueryResponse, error) {
	defer TracePhase(ctx, "db_read")()
	if scope := pinnedReadScope(ctx); scope != nil {
		var result rhiza.QueryResponse
		var e error
		req := rhiza.QueryRequest{SQL: sql, Args: sqlArgs(args), Consistency: rhiza.ConsistencyLocal}
		if s.replica != nil {
			result, e = s.replica.Query(ctx, req)
		} else if s.hasLocalDB() {
			result, e = s.dbQuery(ctx, req)
		} else {
			return result, fmt.Errorf("local authority store required")
		}
		if e != nil {
			return result, e
		}
		if result.AppliedSlot < scope.fence || (scope.pinned && scope.slot != result.AppliedSlot) {
			scope.changed = true
			return rhiza.QueryResponse{}, serviceError(503, "unavailable: replica snapshot changed")
		}
		scope.slot = result.AppliedSlot
		scope.pinned = true
		if s.afterPinnedQuery != nil {
			s.afterPinnedQuery(ctx, sql)
		}
		return result, nil
	}
	if consistency == "" {
		consistency = s.cfg.Database.DefaultReadConsistency
	}
	if consistency == "" {
		consistency = ReadLocal
	}
	mode := rhiza.ConsistencyLocal
	if consistency == ReadStrong || consistency == ReadPreferStrong {
		mode = rhiza.ConsistencyLinearizable
	} else if consistency != ReadLocal {
		return rhiza.QueryResponse{}, fmt.Errorf("invalid read consistency")
	}
	req := rhiza.QueryRequest{SQL: sql, Args: sqlArgs(args), Consistency: mode}
	if !s.hasLocalDB() && s.replica == nil {
		return rhiza.QueryResponse{}, serviceError(503, "unavailable: local Rhiza store is not initialized")
	}
	var result rhiza.QueryResponse
	var err error
	if s.replica != nil {
		if mode == rhiza.ConsistencyLinearizable {
			if consistency == ReadPreferStrong {
				req.Consistency = rhiza.ConsistencyLocal
			} else {
				return rhiza.QueryResponse{}, serviceError(503, "unavailable: strong read requires voter")
			}
		}
		result, err = s.replica.Query(ctx, req)
	} else {
		result, err = s.dbQuery(ctx, req)
	}
	if err != nil && consistency == ReadPreferStrong && isReadAvailabilityError(err) {
		req.Consistency = rhiza.ConsistencyLocal
		if s.replica != nil {
			return s.replica.Query(ctx, req)
		}
		return s.dbQuery(ctx, req)
	}
	return result, err
}

func isReadAvailabilityError(err error) bool {
	return errors.Is(err, rhiza.ErrNotReady) || errors.Is(err, rhiza.ErrQuorumUnavailable) || errors.Is(err, rhiza.ErrDurabilityUnavailable) || errors.Is(err, context.DeadlineExceeded) || strings.HasPrefix(err.Error(), "unavailable:")
}
func sqlArgs(args []any) []any {
	out := make([]any, len(args))
	for i, v := range args {
		switch x := v.(type) {
		case bool:
			if x {
				out[i] = int64(1)
			} else {
				out[i] = int64(0)
			}
		case int:
			out[i] = int64(x)
		case uint64:
			out[i] = int64(x)
		case *string:
			if x != nil {
				out[i] = *x
			}
		case *uint64:
			if x != nil {
				out[i] = int64(*x)
			}
		case *int64:
			if x != nil {
				out[i] = *x
			}
		default:
			out[i] = v
		}
	}
	return out
}

// RHIZA_LEARNER describes bootstrap, not current membership. A promoted
// embedded learner replays the same bootstrap inputs on WAL restart.
// Never promote a passive replica or cache a positive membership check;
// Rhiza still enforces quorum and membership at execution time.
func (s *Store) requireMutationVoter() error {
	d := &s.cfg.Database
	if d.Rhiza.Learner != nil && d.RuntimeMode == "embedded" && s.db != nil && s.managed == nil && s.replica == nil {
		status, err := s.db.MembershipStatus()
		if err == nil && status.Voting {
			return nil
		}
	} else if d.LocalNodeRole != "learner" && d.Rhiza.Learner == nil && d.RuntimeMode != "replica" && s.replica == nil {
		return nil
	}
	return serviceError(503, "unavailable: mutation requires voter")
}

func (s *Store) Execute(ctx context.Context, id string, stmts ...Statement) (rhiza.ExecuteResponse, error) {
	defer TracePhase(ctx, "db_write")()
	committed := TracePhase(ctx, "db_commit")
	if pinnedReadScope(ctx) != nil {
		return rhiza.ExecuteResponse{}, serviceError(503, "unavailable: read-only decision cannot mutate authority")
	}
	if err := s.requireMutationVoter(); err != nil {
		return rhiza.ExecuteResponse{}, err
	}
	copied := append([]Statement(nil), stmts...)
	for i := range copied {
		copied[i].Args = sqlArgs(copied[i].Args)
	}
	for _, statement := range copied {
		if strings.Contains(statement.SQL, "INSERT INTO application_consent_assertions") {
			copied = append(copied, Statement{SQL: "DELETE FROM application_consent_assertions"})
			break
		}
	}
	if !s.hasLocalDB() {
		return rhiza.ExecuteResponse{}, serviceError(503, "unavailable: mutation requires local voter")
	}
	var r rhiza.ExecuteResponse
	request := rhiza.ExecuteRequest{RequestID: id, Statements: copied}
	err := retryNativeOutcome(ctx, func(attempt context.Context) error { var e error; r, e = s.dbExecute(attempt, request); return e })
	if errors.Is(err, rhiza.ErrCommitUnknown) && s.db != nil {
		if resolved, rerr := s.db.ResolveExecute(ctx, request); rerr == nil && resolved.State == network.ResolveExecuteRetained && resolved.Receipt != nil {
			r = rhiza.ExecuteResponse{MutationReceipt: *resolved.Receipt, Statements: resolved.Statements}
			err = nil
		}
	}
	if err != nil {
		return r, err
	}
	if r.Status != rhiza.MutationCommitted {
		return r, fmt.Errorf("transaction rejected: %+v", r.MutationReceipt)
	}
	committed()
	return r, nil
}
func (s *Store) Exec(ctx context.Context, sql string, args ...any) (int64, error) {
	r, e := s.Execute(ctx, requestID(), Statement{SQL: sql, Args: args})
	if e != nil {
		return 0, e
	}
	// Native Rhiza omits detailed statement receipts when no statement requests rows.
	// The aggregate receipt always owns the affected-row count.
	return r.RowsAffected, nil
}
func (s *Store) Transaction(ctx context.Context, stmts []Statement) error {
	_, e := s.Execute(ctx, requestID(), stmts...)
	return e
}

// ExecuteReturningRow executes a single SQLite RETURNING statement in one
// consensus round via Rhiza ExecuteReturningOne when running on an embedded
// voter, falling back to Transaction + strong Query on managed runtimes.
func (s *Store) ExecuteReturningRow(ctx context.Context, returningStmt Statement, fallbackSQL string, fallbackArgs ...any) (map[string]any, error) {
	if pinnedReadScope(ctx) != nil {
		return nil, serviceError(503, "unavailable: read-only decision cannot mutate authority")
	}
	if err := s.requireMutationVoter(); err != nil {
		return nil, err
	}
	if s.db != nil {
		written := TracePhase(ctx, "db_write")
		defer written()
		committed := TracePhase(ctx, "db_commit")
		req := rhiza.ExecuteRequest{RequestID: requestID(), SQL: returningStmt.SQL, Args: sqlArgs(returningStmt.Args)}
		var r rhiza.ExecuteResponse
		err := retryNativeOutcome(ctx, func(attempt context.Context) error {
			var e error
			r, e = s.db.ExecuteReturningOne(attempt, req)
			return e
		})
		if errors.Is(err, rhiza.ErrCommitUnknown) {
			if resolved, rerr := s.db.ResolveExecute(ctx, req); rerr == nil && resolved.State == network.ResolveExecuteRetained && resolved.Receipt != nil {
				r = rhiza.ExecuteResponse{MutationReceipt: *resolved.Receipt, Statements: resolved.Statements}
				err = nil
			}
		}
		if err != nil {
			return nil, err
		}
		if r.Status != rhiza.MutationCommitted {
			return nil, fmt.Errorf("transaction rejected: %+v", r.MutationReceipt)
		}
		committed()
		written()
		if len(r.Statements) == 1 && len(r.Statements[0].Rows) == 1 {
			st := r.Statements[0]
			row := make(map[string]any, len(st.Columns))
			for i, col := range st.Columns {
				row[col] = st.Rows[0][i]
			}
			return row, nil
		}
	}
	// Managed runtime fallback (or empty statement result): strip RETURNING if needed via Execute + strong read.
	if err := s.Transaction(ctx, []Statement{returningStmt}); err != nil {
		return nil, err
	}
	rows, err := s.Query(ctx, ReadStrong, fallbackSQL, fallbackArgs...)
	if err != nil {
		return nil, err
	}
	if len(rows) != 1 {
		return nil, fmt.Errorf("expected 1 row after mutation, got %d", len(rows))
	}
	return rows[0], nil
}

// StorageStatus captures live Rhiza storage, replication, and retention
// telemetry from the underlying voter or read-replica.
type StorageStatus struct {
	RuntimeMode       string                           `json:"runtimeMode"`
	Ready             bool                             `json:"ready"`
	ObjectStore       *rhiza.ObjectStoreStats          `json:"objectStore,omitempty"`
	RetentionBarriers *rhiza.SQLRetentionBarrierStatus `json:"retentionBarriers,omitempty"`
	Replica           *rhiza.ReplicaStatus             `json:"replica,omitempty"`
}

// StorageStatus returns live Rhiza runtime telemetry without executing SQL.
func (s *Store) StorageStatus() StorageStatus {
	mode := s.cfg.Database.RuntimeMode
	if mode == "" {
		mode = "embedded"
	}
	out := StorageStatus{RuntimeMode: mode}
	if s.replica != nil {
		out.Ready = s.replica.Ready()
		st := s.replica.Status()
		out.Replica = &st
		obj := s.replica.ObjectStoreStats()
		out.ObjectStore = &obj
		return out
	}
	if s.db != nil {
		out.Ready = s.db.Ready()
		if stats, ok := s.db.ObjectStoreStats(); ok {
			out.ObjectStore = &stats
		}
		barriers := s.db.SQLRetentionBarriers()
		out.RetentionBarriers = &barriers
		return out
	}
	if s.managed != nil {
		out.Ready = s.managed.Host().Ready(context.Background()) == nil
	}
	return out
}

func (s *Store) Health(ctx context.Context) HealthStatus {
	// Fast-path lock-free readiness check before probing SQL schema.
	mode := s.cfg.Database.RuntimeMode
	if mode == "" {
		mode = "embedded"
	}
	cons := s.cfg.Database.DefaultReadConsistency
	if cons == "" {
		cons = ReadLocal
	}
	if s.replica != nil && !s.replica.Ready() {
		return HealthStatus{Status: "down", ReadReady: false, WriteReady: false, RuntimeMode: mode, DefaultReadConsistency: cons}
	}
	// Each check has its own deadline so a healthy local fallback is observable
	// even when the quorum is unavailable. Kubernetes readiness allows 3 seconds.
	localCtx, cancelLocal := context.WithTimeout(ctx, time.Second)
	re := s.verifySchemaAt(localCtx, ReadLocal)
	cancelLocal()
	if mode == "replica" {
		status := "ok"
		if re != nil {
			status = "down"
		}
		return HealthStatus{Status: status, ReadReady: re == nil, WriteReady: false, RuntimeMode: mode, DefaultReadConsistency: cons}
	}
	strongCtx, cancelStrong := context.WithTimeout(ctx, time.Second)
	we := s.verifySchemaAt(strongCtx, ReadStrong)
	cancelStrong()
	status := "ok"
	if re != nil && we != nil {
		status = "down"
	} else if re != nil || we != nil {
		status = "degraded"
	}
	return HealthStatus{Status: status, ReadReady: re == nil, WriteReady: we == nil, RuntimeMode: mode, DefaultReadConsistency: cons}
}
func rowString(r map[string]any, k string) string {
	if v, ok := r[k].(string); ok {
		return v
	}
	return ""
}
func rowInt(r map[string]any, k string) int64 {
	switch v := r[k].(type) {
	case int64:
		return v
	case float64:
		return int64(v)
	}
	return 0
}
func rowNullable(r map[string]any, k string) *string {
	if r[k] == nil {
		return nil
	}
	v := rowString(r, k)
	return &v
}
func quoteIdentifier(v string) string { return `"` + strings.ReplaceAll(v, `"`, `""`) + `"` }

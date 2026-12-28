package grant

import (
	"context"
	"errors"
	"strings"
	"testing"
)

// Interleave real DDL after discovery, before the corresponding COUNT.
func TestCoarsePreflightConcurrentDrop(t *testing.T) {
	ctx := t.Context()
	s, err := OpenStore(ctx, Config{Database: DatabaseConfig{DataDir: t.TempDir()}})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() {
		if err := s.Close(); err != nil {
			t.Error(err)
		}
	})
	exec := func(t *testing.T, sql string) {
		t.Helper()
		if _, err := s.Exec(ctx, sql); err != nil {
			t.Fatal(err)
		}
	}
	for _, tc := range []struct{ table, setup, drop string }{
		{"role_action_field_views", "CREATE TABLE role_action_field_views(id TEXT)", "DROP TABLE role_action_field_views"},
		{"field_view_policy_audit_outbox", "CREATE TABLE field_view_policy_audit_outbox(id TEXT)", "DROP TABLE field_view_policy_audit_outbox"},
		{"actions", "ALTER TABLE actions ADD COLUMN visibility_granting INTEGER NOT NULL DEFAULT 0", "ALTER TABLE actions DROP COLUMN visibility_granting"},
	} {
		t.Run(tc.table, func(t *testing.T) {
			exec(t, tc.setup)
			scans := 0
			err := checkCoarseSchema(ctx, func(sql string) ([]map[string]any, error) {
				if strings.HasPrefix(sql, "SELECT name FROM sqlite_schema") {
					scans++
				}
				if strings.HasPrefix(sql, "SELECT COUNT(*) AS n FROM "+quoteIdentifier(tc.table)) {
					exec(t, tc.drop)
				}
				return s.Query(ctx, ReadStrong, sql)
			})
			if err != nil || scans != 2 {
				t.Fatalf("scans=%d err=%v", scans, err)
			}
		})
	}
}

// A fresh scan must reconsider already checked objects, not skip failed counts.
func TestCoarsePreflightRecheckGuards(t *testing.T) {
	const table = "field_view_policy_audit_outbox"
	missing := errors.New("no such table: " + table)
	for _, tc := range []struct {
		name                  string
		failure               error
		wantScans, wantChecks int
	}{
		{"still present", missing, 1, 1},
		{"different error", errors.New("disk failure"), 1, 0},
		{"different table", errors.New("no such table: other"), 1, 0},
		{"prefix collision", errors.New("no such table: " + table + "_other"), 1, 0},
		{"verification failed", missing, 1, 1},
		{"repeated disappearance", missing, 2, 1},
		{"active legacy after drop", missing, 2, 1},
		{"canceled", missing, 1, 0},
	} {
		t.Run(tc.name, func(t *testing.T) {
			ctx, cancel := context.WithCancel(t.Context())
			defer cancel()
			scans, checks := 0, 0
			err := checkCoarseSchema(ctx, func(sql string) ([]map[string]any, error) {
				switch {
				case strings.HasPrefix(sql, "SELECT name FROM sqlite_schema"):
					scans++
					return []map[string]any{{"name": "mask_catalog_active"}, {"name": table}}, nil
				case strings.Contains(sql, "FROM "+quoteIdentifier("mask_catalog_active")):
					var n int64
					if scans > 1 && tc.name == "active legacy after drop" {
						n = 1
					}
					return []map[string]any{{"n": n}}, nil
				case strings.Contains(sql, "FROM "+quoteIdentifier(table)):
					if tc.name == "canceled" {
						cancel()
					}
					return nil, tc.failure
				case strings.HasPrefix(sql, "SELECT 1 FROM sqlite_schema"):
					checks++
					if tc.name == "still present" {
						return []map[string]any{{}}, nil
					}
					if tc.name == "verification failed" {
						return nil, context.DeadlineExceeded
					}
					return nil, nil
				default:
					t.Fatalf("unexpected query %s", sql)
					return nil, nil
				}
			})
			if scans != tc.wantScans || checks != tc.wantChecks {
				t.Fatalf("scans=%d checks=%d err=%v", scans, checks, err)
			}
			if tc.name == "active legacy after drop" {
				if err == nil || !strings.Contains(err.Error(), "active legacy mask_catalog_active") {
					t.Fatalf("missed active legacy: %v", err)
				}
			} else if !errors.Is(err, tc.failure) {
				t.Fatalf("lost error: %v", err)
			}
		})
	}
}

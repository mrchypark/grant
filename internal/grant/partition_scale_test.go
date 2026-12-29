package grant

import (
	"encoding/binary"
	"fmt"
	"net/http"
	"net/http/httptest"
	"os"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
)

// Count frames on the actual SDK response, not HTTP requests or Write calls.
// The SDK remains responsible for authentication, decoding and installation.
type scaleWire struct {
	requests, resumed, bytes, pages, changes atomic.Int64
}

type scaleWriter struct {
	http.ResponseWriter
	wire            *scaleWire
	header          [69]byte // partition-pages-v1: kind, big-endian length, two 32-byte digests
	used, remaining int
}

func (w *scaleWriter) Write(b []byte) (int, error) {
	n, err := w.ResponseWriter.Write(b)
	w.wire.bytes.Add(int64(n))
	if w.Header().Get("Content-Type") != "application/vnd.rhiza.partition-pages-v1" {
		return n, err
	}
	for data := b[:n]; len(data) > 0; {
		if w.remaining > 0 {
			skip := min(w.remaining, len(data))
			w.remaining -= skip
			data = data[skip:]
			continue
		}
		k := copy(w.header[w.used:], data)
		w.used += k
		data = data[k:]
		if w.used == len(w.header) {
			w.used = 0
			w.remaining = int(binary.BigEndian.Uint32(w.header[1:5]))
			switch w.header[0] {
			case 4, 5:
				w.wire.pages.Add(1)
			case 2, 3:
				w.wire.changes.Add(1)
			}
		}
	}
	return n, err
}

// GRANT_PARTITION_SCALE=1 go test ./internal/grant -run '^TestPartitionScale$' -count=1 -v -timeout=10m
// Sizes are logical binding x action grants, not physical projection rows.
func TestPartitionScale(t *testing.T) {
	if os.Getenv("GRANT_PARTITION_SCALE") != "1" {
		t.Skip("opt-in scale measurement")
	}
	for _, n := range []int{8000, 10000, 50000, 100000, 220000} {
		t.Run(fmt.Sprint(n), func(t *testing.T) {
			ctx := t.Context()
			must := func(err error) {
				t.Helper()
				if err != nil {
					t.Fatal(err)
				}
			}
			st, err := OpenStore(ctx, Config{Database: DatabaseConfig{DataDir: t.TempDir()}})
			must(err)
			defer func() {
				if err := st.Close(); err != nil {
					t.Error(err)
				}
			}()
			must(st.EnsureBootstrapData(ctx))
			exec := func(q string) { t.Helper(); _, err := st.Exec(ctx, q); must(err) }
			exec("INSERT INTO service_providers(id,name,active,created_at,updated_at) VALUES('scale','Scale',1,'now','now')")
			for r := range 2 {
				exec(fmt.Sprintf("INSERT INTO roles(id,organization_id,code,name,created_at,updated_at) VALUES('reader%d','conalog-grant','reader%d','Reader%d','now','now')", r, r, r))
				for j := range 20 {
					a := fmt.Sprintf("report%d.read", 20*r+j)
					exec(fmt.Sprintf("INSERT INTO actions(id,provider_id,code,name,risk_level,grantable_to_applications,created_at,updated_at) VALUES('scale.%[1]s','scale','%[1]s','%[1]s','low',0,'now','now')", a))
					exec(fmt.Sprintf("INSERT INTO role_actions(role_id,action_id) VALUES('reader%d','scale.%s')", r, a))
				}
			}
			var users, members []string
			for i := range 100 {
				users = append(users, fmt.Sprintf("('user%d','Reader',1,'now')", i))
				members = append(members, fmt.Sprintf("('member%d','conalog-grant','user%d','member','active','now','now')", i, i))
			}
			exec("INSERT INTO users(id,display_name,active,created_at) VALUES " + strings.Join(users, ","))
			exec("INSERT INTO organization_memberships(id,organization_id,user_id,membership_role,status,created_at,updated_at) VALUES " + strings.Join(members, ","))
			for plant := range n / 2000 {
				var bindings []string
				for u := range 100 {
					bindings = append(bindings, fmt.Sprintf("('binding%d-%d','user','user%d','conalog-grant','scale','plant','plant%d','reader%d','active','conalog-grant','now','now')", plant, u, u, plant, u%2))
				}
				exec("INSERT INTO role_bindings(id,subject_type,subject_id,subject_organization_id,provider_id,resource_type,resource_id,role_id,state,created_by_user_id,created_at,updated_at) VALUES " + strings.Join(bindings, ","))
			}
			count, err := st.QueryRaw(ctx, ReadStrong, "SELECT COUNT(*) FROM role_bindings b JOIN role_actions a ON a.role_id=b.role_id WHERE b.provider_id='scale' AND b.state='active'")
			must(err)
			if count.Rows[0][0] != int64(n) {
				t.Fatal(count.Rows)
			}
			refresh := func() int {
				start := time.Now()
				rows, err := st.RefreshProviderAuthzProjection(ctx, "scale")
				must(err)
				t.Logf("refresh=%s physical_rows=%d", time.Since(start), rows)
				return rows
			}
			rows := refresh()
			if n == 220000 && rows <= 10000 {
				t.Fatalf("scale fixture only produced %d physical rows", rows)
			}
			size, err := st.QueryRaw(ctx, ReadStrong, `SELECT SUM(length(CAST(partition_id || entry_key || entry_kind ||
 ifnull(organization_id,'') || ifnull(subject_type,'') || ifnull(subject_id,'') || ifnull(application_id,'') ||
 ifnull(action_id,'') || ifnull(resource_type,'') || ifnull(resource_id,'') || CAST(allow AS TEXT) ||
 ifnull(valid_from,'') || ifnull(valid_until,'') || ifnull(payload_json,'') AS BLOB)))
 FROM provider_authz_projection WHERE partition_id=?`, "scale")
			must(err)
			t.Logf("projection_value_bytes=%v", size.Rows[0][0])
			const token = "scale-test-token-0123456789abcdef"
			h, err := st.PartitionHandler("scale", token)
			must(err)
			var wire scaleWire
			var base atomic.Uint64
			srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
				wire.requests.Add(1)
				if slot := base.Load(); slot != 0 && r.URL.Query().Get("since") == fmt.Sprint(slot) {
					wire.resumed.Add(1)
				}
				h.ServeHTTP(&scaleWriter{ResponseWriter: w, wire: &wire}, r)
			}))
			defer srv.Close()
			l, err := OpenPartitionLearner(PartitionLearnerConfig{Endpoint: srv.URL + "/partition", Token: token, ProviderID: "scale", LongPollWait: time.Second})
			must(err)
			defer func() {
				if err := l.Close(); err != nil {
					t.Error(err)
				}
			}()
			syncRows := func(want int) {
				wire.bytes.Store(0)
				wire.requests.Store(0)
				wire.pages.Store(0)
				wire.changes.Store(0)
				wire.resumed.Store(0)
				start := time.Now()
				err := l.Sync(ctx)
				t.Logf("sync=%s requests=%d snapshot_pages=%d change_frames=%d resumed=%d HTTP_body_bytes=%d slot=%d", time.Since(start), wire.requests.Load(), wire.pages.Load(), wire.changes.Load(), wire.resumed.Load(), wire.bytes.Load(), l.Status().AppliedSlot)
				must(err)
				res, err := l.Query(ctx, "local", "SELECT COUNT(*) FROM provider_authz_projection WHERE partition_id='scale'")
				must(err)
				if res.Rows[0][0] != int64(want) {
					t.Fatal(res.Rows, want)
				}
			}
			syncRows(rows)
			initialBytes := wire.bytes.Load()
			base.Store(l.Status().AppliedSlot)
			if n == 220000 && wire.pages.Load() < 3 {
				t.Errorf("want at least three snapshot pages for %d rows at 4096 rows per page", rows)
			}
			check := func(u, p, a int, want bool) time.Duration {
				req := ProjectionCheckRequest{OrganizationID: "conalog-grant", SubjectType: "user", SubjectID: fmt.Sprintf("user%d", u), ResourceType: "plant", ResourceID: fmt.Sprintf("plant%d", p), ActionID: fmt.Sprintf("scale.report%d.read", a), Consistency: "local"}
				start := time.Now()
				got, _, err := l.CheckProjectionPermission(ctx, req)
				d := time.Since(start)
				if err != nil || got != want {
					t.Fatalf("%+v got %v want %v err %v", req, got, want, err)
				}
				return d
			}
			check(0, 0, 0, true)
			check(99, n/2000-1, 39, true)
			check(0, n/2000, 0, false)
			var allow, deny []time.Duration
			for i := range 200 {
				u, p := i%100, (37*i+i/100)%(n/2000)
				a := 20*(u%2) + (i/10)%20
				allow = append(allow, check(u, p, a, true))
				deny = append(deny, check(u, p, (a+20)%40, false))
			}
			for name, samples := range map[string][]time.Duration{"allow": allow, "deny": deny} {
				slices.Sort(samples)
				t.Logf("local %s samples=%d p50=%s p95=%s", name, len(samples), samples[99], samples[189])
			}
			exec("UPDATE role_bindings SET state='disabled' WHERE id='binding0-0'")
			after := refresh()
			if after != rows-1 {
				t.Fatalf("revoke left %d rows, want %d", after, rows-1)
			}
			syncRows(after)
			if l.Status().AppliedSlot <= base.Load() || wire.resumed.Load() != 1 || wire.requests.Load() != 1 || wire.pages.Load() != 0 || wire.changes.Load() == 0 || wire.bytes.Load() <= 0 || wire.bytes.Load() >= initialBytes/2 {
				t.Error("expected a small incremental response from the initial slot")
			}
			for a := range 20 {
				check(0, 0, a, false)
			}
			check(0, 1, 0, true)
			check(2, 0, 0, true)
		})
	}
}

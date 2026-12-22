package grant

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"slices"
	"sort"
	"strings"
)

type clusterRestoreAdmission struct {
	TopologyDigest string   `json:"topologyDigest"`
	StorageDigest  string   `json:"storageDigest"`
	Version        int      `json:"version"`
	ClusterID      string   `json:"clusterId"`
	SnapshotDigest string   `json:"snapshotDigest"`
	Members        []string `json:"members"`
}

func restoreAdmission(cfg Config, snap StoreSnapshot) (clusterRestoreAdmission, error) {
	a := clusterRestoreAdmission{Version: 1, ClusterID: cfg.Database.ClusterID, SnapshotDigest: snap.Digest}
	if cfg.Database.Rhiza.ClusterID != "" {
		a.ClusterID = cfg.Database.Rhiza.ClusterID
	}
	members := cfg.Database.Members
	if len(cfg.Database.Rhiza.Members) > 0 {
		members = cfg.Database.Rhiza.Members
	}
	members = slices.Clone(members)
	sort.Slice(members, func(i, j int) bool { return members[i].ID < members[j].ID })
	for _, m := range members {
		if m.ID == "" || (len(a.Members) > 0 && a.Members[len(a.Members)-1] == string(m.ID)) {
			return a, fmt.Errorf("restore member IDs must be nonempty and unique")
		}
		a.Members = append(a.Members, string(m.ID))
	}
	topology, _ := canonicalJSON(members, "")
	a.TopologyDigest = digestBytes([]byte(topology))
	sort.Strings(a.Members)
	r := cfg.Database.Rhiza
	storage, _ := canonicalJSON([]string{r.ObjStoreProvider, r.ObjStoreEndpoint, r.ObjStoreBucket, strings.Trim(r.ObjStorePrefix, "/"), r.ObjStoreRegion}, "")
	a.StorageDigest = digestBytes([]byte(storage))
	if a.ClusterID == "" || a.ClusterID == snap.ClusterID || len(a.Members) < 3 || r.ObjStoreProvider != "s3" || r.ObjStoreBucket == "" || strings.Trim(r.ObjStorePrefix, "/") == "" || cfg.Database.RuntimeMode == "remote" || cfg.Database.RuntimeMode == "split" || cfg.Database.LocalNodeRole == "learner" {
		return a, fmt.Errorf("cluster restore requires a new cluster identity, at least three explicit voters, and a dedicated S3 prefix")
	}
	if snap.Backend == "rhiza" && snap.ClusterID == "" {
		return a, fmt.Errorf("Rhiza snapshot lacks source cluster identity")
	}
	return a, nil
}
func admissionKey(cfg Config) string {
	return strings.Trim(cfg.Database.Rhiza.ObjStorePrefix, "/") + "/grant-restore/admission.json"
}
func (s *Store) restoreCanonicalAtomic(ctx context.Context, snap StoreSnapshot, clusterID string) error {
	if e := ValidateStoreSnapshot(snap); e != nil {
		return e
	}
	existing, e := s.Query(ctx, ReadStrong, "SELECT snapshot_digest,cluster_id FROM grant_restore_activation WHERE id='active'")
	if e != nil {
		return e
	}
	if len(existing) > 0 {
		if rowString(existing[0], "snapshot_digest") == snap.Digest && rowString(existing[0], "cluster_id") == clusterID {
			return nil
		}
		return fmt.Errorf("cluster already restored from another snapshot")
	}
	id := strings.TrimPrefix(snap.Digest, "sha256:")
	byName := map[string]SnapshotTable{}
	for _, t := range snap.Tables {
		byName[t.Name] = t
		b, e := json.Marshal(t.Rows)
		if e != nil {
			return e
		}
		if e = s.stageText(ctx, id, t.Name, string(b)); e != nil {
			return e
		}
	}
	var empty []string
	for _, name := range applicationTables() {
		empty = append(empty, "NOT EXISTS(SELECT 1 FROM "+quoteIdentifier(name)+")")
	}
	ss := []Statement{assertion("SELECT 1 WHERE NOT EXISTS(SELECT 1 FROM grant_restore_activation) AND " + strings.Join(empty, " AND "))}
	// Physical foreign keys follow canonical DDL table order.
	for _, name := range schemaTableOrder() {
		t, ok := byName[name]
		if !ok {
			continue
		}
		var cols, values []string
		for i, c := range t.Columns {
			cols = append(cols, quoteIdentifier(c))
			values = append(values, fmt.Sprintf("json_extract(j.value,'$[%d]')", i))
		}
		ss = append(ss, Statement{SQL: "INSERT INTO " + quoteIdentifier(t.Name) + "(" + strings.Join(cols, ",") + ") SELECT " + strings.Join(values, ",") + " FROM json_each(" + stagedTextSQL() + ") j", Args: []any{id, t.Name}, ExpectedRowsAffected: &t.Count})
	}
	ss = append(ss, Statement{SQL: "INSERT INTO grant_restore_activation(id,snapshot_digest,cluster_id,activated_at) VALUES('active',?,?,?)", Args: []any{snap.Digest, clusterID, nowString()}}, Statement{SQL: "DELETE FROM grant_import_payloads WHERE import_id=?", Args: []any{id}})
	if e = s.Transaction(ctx, ss); e != nil {
		winner, readErr := s.Query(ctx, ReadStrong, "SELECT snapshot_digest,cluster_id FROM grant_restore_activation WHERE id='active'")
		if readErr == nil && len(winner) == 1 && rowString(winner[0], "snapshot_digest") == snap.Digest && rowString(winner[0], "cluster_id") == clusterID {
			return nil
		}
		return e
	}
	return nil
}
func schemaTableOrder() []string {
	return append(schemaTables(schemaSQL), schemaTables(grpcSchemaV7SQL+"\n"+delegationDDL)...)
}
func reserveRestoreDirectory(cfg Config, raw []byte) error {
	dir := cfg.Database.DataDir
	marker := filepath.Join(dir, "grant-cluster-restore.json")
	if b, e := os.ReadFile(marker); e == nil {
		if bytes.Equal(b, raw) {
			return nil
		}
		return fmt.Errorf("local restore admission differs")
	}
	entries, e := os.ReadDir(dir)
	if e != nil && !os.IsNotExist(e) {
		return e
	}
	if len(entries) > 0 {
		return fmt.Errorf("cluster restore requires fresh data directory or matching interrupted admission")
	}
	if e = os.MkdirAll(dir, 0700); e != nil {
		return e
	}
	return writeDurableExclusive(marker, raw)
}

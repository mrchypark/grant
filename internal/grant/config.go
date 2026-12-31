package grant

import (
	"encoding/json"
	"fmt"
	"github.com/mrchypark/rhiza"
	"net/url"
	"os"
	"strconv"
	"strings"
	"time"
)

type ReadConsistency = string

const (
	ReadLocal        = "local"
	ReadStrong       = "strong"
	ReadPreferStrong = "prefer-strong"
)

type ServerConfig struct{ BindAddr string }
type SecurityConfig struct {
	MasterKey, AppAuthKey, HTTPCapabilityPEPClientID, ManagementApplicationID, ManagementOrganizationID, BootstrapUserID, BootstrapUserName string
}
type JWTConfig struct {
	JWKSURL             string
	UserInfoURL         string
	Issuer              string
	Audience            string // Comma-separated exact audiences, in preference order.
	ClientID            string
	JWKSCacheTTLSeconds uint64
}
type AuthConfig struct {
	JWT JWTConfig
}
type DatabaseConfig struct {
	DataDir, NodeID, ClusterID, PeerAddr, RuntimeMode, LocalNodeRole, DefaultReadConsistency, LegacyDataDir string
	Members                                                                                                 []rhiza.Member
	Rhiza                                                                                                   rhiza.Config
	Replica                                                                                                 rhiza.ReplicaConfig
	OperatorBindAddr                                                                                        string
}
type Config struct {
	Delegation *DelegationConfig
	Server     ServerConfig
	Security   SecurityConfig
	Auth       AuthConfig
	Database   DatabaseConfig
}

type configuredMember struct {
	rhiza.Member
	Token string `json:"token"`
}

func envDefault(k, v string) string {
	if x, ok := os.LookupEnv(k); ok {
		return x
	}
	return v
}
func ConfigFromEnv() (Config, error) {
	managementApp := strings.TrimSpace(os.Getenv("GRANT_MANAGEMENT_APPLICATION_ID"))
	legacyManagementApp := strings.TrimSpace(os.Getenv("GRANT_HTTP_CAPABILITY_PEP_APPLICATION_ID"))
	if managementApp != "" && legacyManagementApp != "" && managementApp != legacyManagementApp {
		return Config{}, fmt.Errorf("GRANT_MANAGEMENT_APPLICATION_ID conflicts with deprecated GRANT_HTTP_CAPABILITY_PEP_APPLICATION_ID")
	}
	if managementApp == "" {
		managementApp = legacyManagementApp
	}
	c := Config{Server: ServerConfig{BindAddr: envDefault("GRANT_BIND_ADDR", "0.0.0.0:8080")}, Security: SecurityConfig{MasterKey: os.Getenv("GRANT_MASTER_KEY"), AppAuthKey: os.Getenv("GRANT_APP_AUTH_KEY"), HTTPCapabilityPEPClientID: strings.TrimSpace(os.Getenv("GRANT_HTTP_CAPABILITY_PEP_CLIENT_ID")), ManagementApplicationID: managementApp, ManagementOrganizationID: strings.TrimSpace(os.Getenv("GRANT_MANAGEMENT_ORGANIZATION_ID")), BootstrapUserID: envDefault("GRANT_BOOTSTRAP_USER_ID", "conalog-grant"), BootstrapUserName: envDefault("GRANT_BOOTSTRAP_USER_NAME", "Conalog Grant")}}
	if c.Security.MasterKey == "" || c.Security.MasterKey == "dev-only-master-key" {
		return c, fmt.Errorf("GRANT_MASTER_KEY is required and must not use the dev placeholder")
	}
	if c.Security.AppAuthKey == "" || c.Security.AppAuthKey == c.Security.MasterKey {
		return c, fmt.Errorf("GRANT_APP_AUTH_KEY is required and must differ from GRANT_MASTER_KEY")
	}
	ttl, err := strconv.ParseUint(envDefault("GRANT_JWT_JWKS_CACHE_TTL_SECONDS", "300"), 10, 64)
	if err != nil {
		return c, err
	}
	c.Auth.JWT = JWTConfig{
		JWKSURL:             strings.TrimSpace(os.Getenv("GRANT_JWT_JWKS_URL")),
		UserInfoURL:         strings.TrimSpace(os.Getenv("GRANT_JWT_USERINFO_URL")),
		Issuer:              strings.TrimSpace(os.Getenv("GRANT_JWT_ISSUER")),
		Audience:            strings.TrimSpace(os.Getenv("GRANT_JWT_AUDIENCE")),
		ClientID:            strings.TrimSpace(os.Getenv("GRANT_JWT_CLIENT_ID")),
		JWKSCacheTTLSeconds: ttl,
	}
	if err := ValidateJWTConfig(c.Auth.JWT); err != nil {
		return c, err
	}
	c.Database = DatabaseConfig{DataDir: envDefault("GRANT_DATA_DIR", "./rhiza-data"), NodeID: envDefault("GRANT_NODE_ID", "grant-1"), ClusterID: envDefault("GRANT_CLUSTER_ID", "grant"), PeerAddr: envDefault("GRANT_PEER_ADDR", "127.0.0.1:0"), RuntimeMode: envDefault("GRANT_RUNTIME_MODE", "embedded"), LocalNodeRole: envDefault("GRANT_LOCAL_NODE_ROLE", "voter"), DefaultReadConsistency: envDefault("GRANT_READ_CONSISTENCY", ReadLocal), LegacyDataDir: os.Getenv("HQL_DATA_DIR")}
	switch c.Database.DefaultReadConsistency {
	case ReadLocal, ReadStrong, ReadPreferStrong:
	default:
		return c, fmt.Errorf("invalid read consistency")
	}
	if err := loadDelegationConfig(&c); err != nil {
		return c, err
	}
	if err := loadDatabaseConfig(&c); err != nil {
		return c, err
	}
	return c, nil
}

func loadDatabaseConfig(c *Config) error {
	if os.Getenv("RHIZA_BIND_ADDR") != "" {
		return loadOperatorDatabaseConfig(c)
	}
	d := &c.Database
	d.NodeID = envDefault("GRANT_NODE_ID", envDefault("POD_NAME", "grant-1"))
	switch d.LocalNodeRole {
	case "voter":
	case "learner":
		return fmt.Errorf("legacy GRANT_LOCAL_NODE_ROLE=learner has been removed; use GRANT_RUNTIME_MODE=replica (grant-learner) or the grant-partition-learner binary")
	default:
		return fmt.Errorf("invalid local node role")
	}
	switch d.RuntimeMode {
	case "embedded", "replica":
	default:
		return fmt.Errorf("invalid runtime mode")
	}
	var clusterMembers []configuredMember
	clusterMembersSet := os.Getenv("GRANT_CLUSTER_MEMBERS") != ""
	if raw := os.Getenv("GRANT_CLUSTER_MEMBERS"); raw != "" {
		if e := json.Unmarshal([]byte(raw), &clusterMembers); e != nil {
			return e
		}
	}
	var rhizaMembers []configuredMember
	rhizaMembersSet := false
	if raw := os.Getenv("GRANT_RHIZA_CONFIG_JSON"); raw != "" {
		if e := json.Unmarshal([]byte(raw), &d.Rhiza); e != nil {
			return e
		}
		var fields map[string]json.RawMessage
		if e := json.Unmarshal([]byte(raw), &fields); e != nil {
			return e
		}
		for name, value := range fields {
			if strings.EqualFold(name, "members") {
				rhizaMembersSet = true
				if e := json.Unmarshal(value, &rhizaMembers); e != nil {
					return e
				}
			}
		}
	}
	if raw := os.Getenv("GRANT_RHIZA_REPLICA_CONFIG_JSON"); raw != "" {
		if e := json.Unmarshal([]byte(raw), &d.Replica); e != nil {
			return e
		}
	}
	if d.RuntimeMode == "replica" {
		if d.Rhiza.PeerToken != "" || os.Getenv("RHIZA_PEER_TOKEN") != "" {
			return fmt.Errorf("replica must not receive a voter peer token")
		}
		if len(d.Replica.Members) == 0 {
			return fmt.Errorf("replica requires public replica members")
		}
	}
	effective, err := effectiveRhizaConfig(*d)
	if err != nil {
		return err
	}
	peerToken := d.Rhiza.PeerToken
	if token := os.Getenv("RHIZA_PEER_TOKEN"); token != "" {
		if peerToken != "" && peerToken != token {
			return fmt.Errorf("RHIZA_PEER_TOKEN does not match configured peer token")
		}
		peerToken = token
	}
	isReplica := d.RuntimeMode == "replica"
	if clusterMembersSet {
		d.Members, peerToken, err = publicMembers(clusterMembers, effective.ClusterID, effective.NodeID, peerToken, isReplica)
		if err != nil {
			return err
		}
	}
	if rhizaMembersSet {
		d.Rhiza.Members, peerToken, err = publicMembers(rhizaMembers, effective.ClusterID, effective.NodeID, peerToken, isReplica)
		if err != nil {
			return err
		}
	}
	if isReplica && peerToken != "" {
		return fmt.Errorf("replica must not receive a voter peer token")
	}
	d.Rhiza.PeerToken = peerToken
	if _, err := effectiveRhizaConfig(*d); err != nil {
		return err
	}
	r := &d.Rhiza
	if err := applyRhizaTuningEnv(r, &d.Replica, isReplica); err != nil {
		return err
	}
	for _, v := range []struct {
		k string
		p *string
	}{{"PROVIDER", &r.ObjStoreProvider}, {"ENDPOINT", &r.ObjStoreEndpoint}, {"BUCKET", &r.ObjStoreBucket}, {"DIR", &r.ObjStoreDir}, {"PREFIX", &r.ObjStorePrefix}, {"REGION", &r.ObjStoreRegion}, {"ACCESS_KEY", &r.ObjStoreAccessKey}, {"SECRET_KEY", &r.ObjStoreSecretKey}, {"SESSION_TOKEN", &r.ObjStoreSessionToken}} {
		if value, ok := os.LookupEnv("RHIZA_OBJSTORE_" + v.k); ok {
			*v.p = value
		}
	}
	if raw := os.Getenv("RHIZA_OBJSTORE_DURABILITY"); raw != "" {
		switch raw {
		case "async":
			r.ObjStoreDurability = rhiza.ObjectStoreDurabilityAsync
		case "before-ack":
			r.ObjStoreDurability = rhiza.ObjectStoreDurabilityBeforeAck
		default:
			return fmt.Errorf("invalid object store durability")
		}
	}
	if raw := os.Getenv("RHIZA_OBJSTORE_INSECURE"); raw != "" {
		v, e := strconv.ParseBool(raw)
		if e != nil {
			return e
		}
		r.ObjStoreInsecure = v
	}
	if strings.Contains(r.ObjStoreEndpoint, "://") {
		u, e := url.Parse(r.ObjStoreEndpoint)
		if e != nil || u.Host == "" || u.User != nil || (u.Path != "" && u.Path != "/") || u.RawQuery != "" || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
			return fmt.Errorf("object-store endpoint must be an HTTP(S) origin")
		}
		r.ObjStoreEndpoint = u.Host
		if u.Scheme == "http" {
			r.ObjStoreInsecure = true
		}
	}
	return nil
}

func applyRhizaTuningEnv(r *rhiza.Config, rep *rhiza.ReplicaConfig, isReplica bool) error {
	parseBool := func(key string, dst *bool) error {
		raw := strings.TrimSpace(os.Getenv(key))
		if raw == "" {
			return nil
		}
		v, err := strconv.ParseBool(raw)
		if err != nil {
			return fmt.Errorf("invalid %s", key)
		}
		*dst = v
		return nil
	}
	parseDur := func(key string, dst *time.Duration, ok func(time.Duration) bool) error {
		raw := strings.TrimSpace(os.Getenv(key))
		if raw == "" {
			return nil
		}
		v, err := time.ParseDuration(raw)
		if err != nil || !ok(v) {
			return fmt.Errorf("invalid %s", key)
		}
		*dst = v
		return nil
	}
	parseInt := func(key string, dst *int, ok func(int) bool) error {
		raw := strings.TrimSpace(os.Getenv(key))
		if raw == "" {
			return nil
		}
		v, err := strconv.Atoi(raw)
		if err != nil || !ok(v) {
			return fmt.Errorf("invalid %s", key)
		}
		*dst = v
		return nil
	}
	parseInt64 := func(key string, dst *int64, ok func(int64) bool) error {
		raw := strings.TrimSpace(os.Getenv(key))
		if raw == "" {
			return nil
		}
		v, err := strconv.ParseInt(raw, 10, 64)
		if err != nil || !ok(v) {
			return fmt.Errorf("invalid %s", key)
		}
		*dst = v
		return nil
	}

	if err := parseBool("RHIZA_OBJSTORE_ARCHIVE_COMPRESSION", &r.ObjStoreArchiveCompression); err != nil {
		return err
	}
	if err := parseBool("RHIZA_OBJSTORE_ARCHIVE_INLINE", &r.ObjStoreArchiveInline); err != nil {
		return err
	}
	if r.ObjStoreArchiveInline && !r.ObjStoreArchiveCompression {
		return fmt.Errorf("Rhiza inline archive requires archive compression")
	}
	if err := parseDur("RHIZA_OBJSTORE_BATCH_DELAY", &r.ObjStoreBatchDelay, func(v time.Duration) bool {
		return v > 0 && v <= time.Second
	}); err != nil {
		return err
	}
	if err := parseInt("RHIZA_OBJSTORE_FLUSH_MAX_SLOTS", &r.ObjStoreFlushMaxSlots, func(v int) bool {
		return v <= 65536
	}); err != nil {
		return err
	}
	if err := parseInt64("RHIZA_OBJSTORE_FLUSH_MAX_BYTES", &r.ObjStoreFlushMaxBytes, func(v int64) bool {
		return v <= 0 || (v >= 64<<10 && v <= 64<<20)
	}); err != nil {
		return err
	}
	if err := parseInt64("RHIZA_MAX_UNFLUSHED_WAL_BYTES", &r.MaxUnflushedWALBytes, func(v int64) bool {
		return v == 0 || v >= 64<<10
	}); err != nil {
		return err
	}
	if err := parseDur("RHIZA_WAL_SYNC_INTERVAL", &r.WALSyncInterval, func(v time.Duration) bool {
		return v == 0 || (v >= 10*time.Millisecond && v <= time.Minute)
	}); err != nil {
		return err
	}
	if err := parseDur("RHIZA_WAL_GROUP_COMMIT_DELAY", &r.WALGroupCommitDelay, func(v time.Duration) bool {
		return v >= 0 && v <= 10*time.Millisecond
	}); err != nil {
		return err
	}
	if err := parseBool("RHIZA_WAL_ASYNC_PERIODIC_SYNC", &r.WALAsyncPeriodicSync); err != nil {
		return err
	}
	if err := parseDur("RHIZA_GENERATION_GUARD_LEASE_TTL", &r.GenerationGuardLeaseTTL, func(v time.Duration) bool {
		return v <= 0 || (v >= 10*time.Millisecond && v <= 30*time.Second)
	}); err != nil {
		return err
	}
	if err := parseDur("RHIZA_ADMISSION_LEASE_TTL", &r.AdmissionLeaseTTL, func(v time.Duration) bool {
		return v <= 0 || (v >= 10*time.Millisecond && v <= 30*time.Second)
	}); err != nil {
		return err
	}

	concurrentDst, longPollDst := &r.MaxConcurrentReads, &r.MaxLongPollReads
	if isReplica && rep != nil {
		concurrentDst, longPollDst = &rep.MaxConcurrentReads, &rep.MaxLongPollReads
	}
	if err := parseInt("RHIZA_MAX_CONCURRENT_READS", concurrentDst, func(v int) bool { return v >= 0 }); err != nil {
		return err
	}
	if err := parseInt("RHIZA_MAX_LONG_POLL_READS", longPollDst, func(v int) bool { return v >= 0 }); err != nil {
		return err
	}
	if *concurrentDst < 0 || *longPollDst < 0 || (*longPollDst > 0 && (*concurrentDst == 0 || *longPollDst > *concurrentDst)) {
		return fmt.Errorf("invalid RHIZA_MAX_LONG_POLL_READS: requires positive MaxConcurrentReads >= MaxLongPollReads")
	}
	return nil
}

// loadOperatorDatabaseConfig uses the generation-owned RHIZA_* environment.
// GRANT's older topology aliases are rejected so a stale Deployment value
// cannot silently replace a generation written by the Rhiza operator.
func loadOperatorDatabaseConfig(c *Config) error {
	for _, key := range []string{
		"GRANT_DATA_DIR", "GRANT_NODE_ID", "GRANT_CLUSTER_ID", "GRANT_PEER_ADDR",
		"GRANT_CLUSTER_MEMBERS", "GRANT_RHIZA_CONFIG_JSON", "GRANT_RHIZA_REPLICA_CONFIG_JSON",
		"GRANT_REMOTE_NODES", "GRANT_CLUSTER_RESTORE_SNAPSHOT",
	} {
		if os.Getenv(key) != "" {
			return fmt.Errorf("%s conflicts with operator-managed RHIZA_* configuration", key)
		}
	}
	if mode := os.Getenv("GRANT_RUNTIME_MODE"); mode != "" && mode != "embedded" {
		return fmt.Errorf("GRANT_RUNTIME_MODE conflicts with operator-managed embedded Rhiza")
	}
	if role := os.Getenv("GRANT_LOCAL_NODE_ROLE"); role != "" && role != "voter" {
		return fmt.Errorf("GRANT_LOCAL_NODE_ROLE conflicts with operator-managed Rhiza learner")
	}

	r, err := rhiza.ConfigFromEnv()
	if err != nil {
		return fmt.Errorf("operator Rhiza environment: %w", err)
	}
	if err := validateOperatorRhizaConfig(r, c.Security); err != nil {
		return err
	}
	c.Database.DataDir = r.DataDir
	c.Database.NodeID = r.NodeID
	c.Database.ClusterID = r.ClusterID
	c.Database.PeerAddr = r.PeerAddr
	c.Database.RuntimeMode = "embedded"
	if r.Learner != nil {
		c.Database.LocalNodeRole = "learner"
	} else {
		c.Database.LocalNodeRole = "voter"
	}
	c.Database.Rhiza = r
	c.Database.OperatorBindAddr = r.BindAddr
	return nil
}

func validateOperatorRhizaConfig(r rhiza.Config, security SecurityConfig) error {
	if r.BindAddr == "" {
		return fmt.Errorf("RHIZA_BIND_ADDR is required for operator-managed Rhiza")
	}
	if len(r.Members) != 3 {
		return fmt.Errorf("operator-managed Rhiza requires exactly three voter members")
	}
	seen := make(map[string]bool, len(r.Members))
	for _, member := range r.Members {
		id := string(member.ID)
		if id == "" || member.PeerURL == "" || member.PublicKey == (rhiza.PublicKey{}) || seen[id] {
			return fmt.Errorf("operator-managed Rhiza has invalid voter membership")
		}
		seen[id] = true
	}
	if !seen[r.NodeID] && r.Learner == nil {
		return fmt.Errorf("RHIZA_NODE_ID is not in operator voter membership")
	}
	if r.Learner == nil {
		if os.Getenv("RHIZA_PEER_TOKENS") == "" {
			return fmt.Errorf("three-voter operator-managed Rhiza requires RHIZA_PEER_TOKENS")
		}
		if len(r.PeerToken) < 32 {
			return fmt.Errorf("RHIZA_PEER_TOKENS/RHIZA_PEER_TOKEN must be at least 32 bytes")
		}
		if r.PeerToken == security.MasterKey || r.PeerToken == security.AppAuthKey {
			return fmt.Errorf("RHIZA_PEER_TOKENS/RHIZA_PEER_TOKEN must differ from Grant business credentials")
		}
		if r.PeerToken == r.AdminToken {
			return fmt.Errorf("RHIZA peer and admin tokens must differ")
		}
	}
	if len(r.AdminToken) < 32 {
		return fmt.Errorf("RHIZA_ADMIN_TOKEN must be at least 32 bytes")
	}
	if r.AdminToken == security.MasterKey || r.AdminToken == security.AppAuthKey {
		return fmt.Errorf("RHIZA_ADMIN_TOKEN must differ from Grant business credentials")
	}
	return nil
}

func publicMembers(input []configuredMember, clusterID, localID, peerToken string, learner bool) ([]rhiza.Member, string, error) {
	if input == nil {
		return nil, peerToken, nil
	}
	members := make([]rhiza.Member, 0, len(input))
	for _, in := range input {
		member := in.Member
		if in.Token != "" {
			if learner {
				return nil, "", fmt.Errorf("learner must not receive voter member tokens")
			}
			key := rhiza.PeerPublicKey(clusterID, string(member.ID), in.Token)
			if member.PublicKey != (rhiza.PublicKey{}) && member.PublicKey != key {
				return nil, "", fmt.Errorf("member public key does not match its token")
			}
			member.PublicKey = key
			if string(member.ID) == localID {
				if peerToken != "" && peerToken != in.Token {
					return nil, "", fmt.Errorf("local peer token does not match membership")
				}
				peerToken = in.Token
			}
		}
		if string(member.ID) == localID && peerToken != "" && rhiza.PeerPublicKey(clusterID, localID, peerToken) != member.PublicKey {
			return nil, "", fmt.Errorf("local peer token does not match membership")
		}
		members = append(members, member)
	}
	return members, peerToken, nil
}

// ValidateJWTConfig validates GRANT_JWT_* settings and enforces HTTPS for
// non-loopback JWKS endpoints. Shared by voter and partition-learner startup.
func ValidateJWTConfig(cfg JWTConfig) error {
	if cfg.JWKSURL == "" {
		return fmt.Errorf("GRANT_JWT_JWKS_URL is required")
	}
	u, e := url.Parse(cfg.JWKSURL)
	if e != nil || u.Host == "" || u.User != nil || u.Fragment != "" || (u.Scheme != "http" && u.Scheme != "https") {
		return fmt.Errorf("invalid GRANT_JWT_JWKS_URL")
	}
	if u.Scheme == "http" {
		host := u.Hostname()
		if host != "127.0.0.1" && host != "localhost" && host != "::1" {
			return fmt.Errorf("GRANT_JWT_JWKS_URL must use https for non-loopback hosts")
		}
	}
	if cfg.UserInfoURL != "" {
		ui, e := url.Parse(cfg.UserInfoURL)
		if e != nil || ui.Host == "" || ui.User != nil || ui.Fragment != "" || (ui.Scheme != "http" && ui.Scheme != "https") {
			return fmt.Errorf("invalid GRANT_JWT_USERINFO_URL")
		}
		if ui.Scheme == "http" {
			host := ui.Hostname()
			if host != "127.0.0.1" && host != "localhost" && host != "::1" {
				return fmt.Errorf("GRANT_JWT_USERINFO_URL must use https for non-loopback hosts")
			}
		}
	}
	if cfg.Issuer == "" {
		return fmt.Errorf("GRANT_JWT_ISSUER is required")
	}
	_, err := configuredJWTAudiences(cfg.Audience)
	return err
}

func configuredJWTAudiences(raw string) ([]string, error) {
	if raw == "" {
		return nil, fmt.Errorf("GRANT_JWT_AUDIENCE is required")
	}
	values := strings.Split(raw, ",")
	for i, value := range values {
		values[i] = strings.TrimSpace(value)
		if values[i] == "" {
			return nil, fmt.Errorf("GRANT_JWT_AUDIENCE contains an empty entry")
		}
	}
	return values, nil
}

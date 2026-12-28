package grant

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rsa"
	"crypto/sha256"
	"encoding/base64"
	"encoding/json"
	"fmt"
	"io"
	"log"
	"math/big"
	"net/http"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"
)

type jwksEntry struct {
	pub crypto.PublicKey
	alg string
}

type verifiedTokenEntry struct {
	identity  ExternalIdentity
	expiresAt time.Time
}

const (
	maxVerifiedTokenCacheEntries = 4096
	verifiedTokenCacheMaxTTL     = 30 * time.Second
)

type jwksCache struct {
	mu          sync.RWMutex
	refreshMu   sync.Mutex
	generation  uint64
	keys        map[string]jwksEntry
	unknownKids map[string]time.Time
	tokens      map[[32]byte]verifiedTokenEntry
	fetchedAt   time.Time
	lastRefresh time.Time
}

// JWKSVerifier verifies RFC 7519 JWTs against a single JWKS endpoint (RFC 7517)
// without depending on Grant's Service or database store.
type JWKSVerifier struct {
	cfg    JWTConfig
	client *http.Client
	cache  jwksCache
}

// NewJWKSVerifier creates a standalone JWKS verifier.
func NewJWKSVerifier(cfg JWTConfig, client *http.Client) *JWKSVerifier {
	var c http.Client
	if client != nil {
		c = *client
	}
	if c.Timeout <= 0 {
		c.Timeout = 5 * time.Second
	}
	if c.CheckRedirect == nil {
		c.CheckRedirect = func(*http.Request, []*http.Request) error {
			return http.ErrUseLastResponse
		}
	}
	return &JWKSVerifier{cfg: cfg, client: &c}
}

func (s *Service) jwksIdentity(ctx context.Context, authorization string) (ExternalIdentity, error) {
	cache := s.jwks
	if cache == nil {
		cache = &jwksCache{}
	}
	v := &JWKSVerifier{cfg: s.cfg.Auth.JWT, client: s.client}
	return verifyJWTWithCache(ctx, v.cfg, v.client, cache, authorization)
}

// Verify validates an Authorization: Bearer <JWT> header using this verifier's
// JWKS cache.
func (v *JWKSVerifier) Verify(ctx context.Context, authorization string) (ExternalIdentity, error) {
	if v == nil || v.client == nil {
		return ExternalIdentity{}, serviceError(503, "JWT JWKS verifier is not configured")
	}
	return verifyJWTWithCache(ctx, v.cfg, v.client, &v.cache, authorization)
}

type jwkDocument struct {
	Keys []jwkKey `json:"keys"`
}

type jwkKey struct {
	Kty string `json:"kty"`
	Use string `json:"use"`
	Alg string `json:"alg"`
	Kid string `json:"kid"`
	Crv string `json:"crv"`
	N   string `json:"n"`
	E   string `json:"e"`
	X   string `json:"x"`
	Y   string `json:"y"`
}

const unknownKidNegativeTTL = 10 * time.Second

const (
	maxProfileNameBytes  = 255
	maxProfileEmailBytes = 320
	maxUserInfoBodyBytes = 64 << 10
)

func sanitizeProfileClaim(raw string, maxBytes int, forbidWhitespace bool) string {
	s := strings.TrimSpace(raw)
	if s == "" || len(s) > maxBytes || !utf8.ValidString(s) {
		return ""
	}
	for _, r := range s {
		if r < 0x20 || r == 0x7f || unicode.IsControl(r) {
			return ""
		}
		if forbidWhitespace && unicode.IsSpace(r) {
			return ""
		}
	}
	return s
}

func resolveProfileClaims(name, preferredUsername, givenName, familyName string, rawEmail *string, emailVerified bool, fallbackSub string) (*string, string, bool) {
	var email *string
	if emailVerified && rawEmail != nil {
		if sanitized := sanitizeProfileClaim(*rawEmail, maxProfileEmailBytes, true); sanitized != "" {
			email = &sanitized
		}
	}
	fullName := strings.TrimSpace(strings.TrimSpace(givenName) + " " + strings.TrimSpace(familyName))
	for _, v := range []string{name, preferredUsername, fullName} {
		if sanitized := sanitizeProfileClaim(v, maxProfileNameBytes, false); sanitized != "" {
			return email, sanitized, true
		}
	}
	if email != nil {
		return email, *email, false
	}
	return email, fallbackSub, false
}

// enrichIdentityFromUserInfo fetches standard OIDC UserInfo profile claims
// (OpenID Connect Core 1.0 §5.3) during POST /api/v1/me/ensure when the access
// token itself does not carry name/email claims. Failures fall back safely to
// the verified JWT identity without breaking user provisioning.
func (s *Service) enrichIdentityFromUserInfo(ctx context.Context, authorization string, identity ExternalIdentity) ExternalIdentity {
	userInfoURL := strings.TrimSpace(s.cfg.Auth.JWT.UserInfoURL)
	if userInfoURL == "" || (identity.HasProfileName && identity.Email != nil) {
		return identity
	}
	token := strings.TrimSpace(authorization)
	if len(token) >= 7 && strings.EqualFold(token[:7], "Bearer ") {
		token = strings.TrimSpace(token[7:])
	}
	if token == "" {
		return identity
	}
	reqCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	req, err := http.NewRequestWithContext(reqCtx, http.MethodGet, userInfoURL, nil)
	if err != nil {
		return identity
	}
	req.Header.Set("Authorization", "Bearer "+token)
	req.Header.Set("Accept", "application/json")
	client := s.client
	if client == nil {
		client = &http.Client{
			Timeout: 5 * time.Second,
			CheckRedirect: func(*http.Request, []*http.Request) error {
				return http.ErrUseLastResponse
			},
		}
	}
	resp, err := client.Do(req)
	if err != nil {
		return identity
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return identity
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, maxUserInfoBodyBytes+1))
	if err != nil || len(body) > maxUserInfoBodyBytes {
		return identity
	}
	var claims struct {
		Sub           string  `json:"sub"`
		Email         *string `json:"email"`
		EmailVerified bool    `json:"email_verified"`
		Name          string  `json:"name"`
		Username      string  `json:"preferred_username"`
		GivenName     string  `json:"given_name"`
		FamilyName    string  `json:"family_name"`
	}
	if err := json.Unmarshal(body, &claims); err != nil {
		return identity
	}
	if strings.TrimSpace(claims.Sub) != identity.ExternalUserID {
		return identity
	}
	email, name, hasProfileName := resolveProfileClaims(claims.Name, claims.Username, claims.GivenName, claims.FamilyName, claims.Email, claims.EmailVerified, identity.ExternalUserID)
	if identity.Email == nil && email != nil {
		identity.Email = email
	}
	if !identity.HasProfileName {
		if hasProfileName {
			identity.DisplayName = name
			identity.HasProfileName = true
		} else if identity.DisplayName == identity.ExternalUserID && identity.Email != nil {
			identity.DisplayName = *identity.Email
		}
	}
	identity.UserInfoVerified = true
	return identity
}

func verifyJWTWithCache(ctx context.Context, cfg JWTConfig, client *http.Client, cache *jwksCache, authorization string) (ExternalIdentity, error) {
	token, err := parseBearerToken(authorization)
	if err != nil {
		return ExternalIdentity{}, err
	}
	if token == "" {
		return ExternalIdentity{}, serviceError(401, "unauthorized: missing bearer token")
	}
	h := sha256.New()
	_, _ = h.Write([]byte(cfg.JWKSURL))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(cfg.Issuer))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(cfg.Audience))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(cfg.ClientID))
	_, _ = h.Write([]byte{0})
	_, _ = h.Write([]byte(token))
	var tokenDigest [32]byte
	h.Sum(tokenDigest[:0])
	nowTime := time.Now()
	if cache != nil {
		cache.mu.RLock()
		if cached, ok := cache.tokens[tokenDigest]; ok && nowTime.Before(cached.expiresAt) {
			cache.mu.RUnlock()
			return cached.identity, nil
		}
		cache.mu.RUnlock()
	}
	parts := strings.Split(token, ".")
	if len(parts) != 3 {
		return ExternalIdentity{}, serviceError(401, "unauthorized: invalid jwt format")
	}
	headerBytes, err := base64.RawURLEncoding.DecodeString(parts[0])
	if err != nil {
		return ExternalIdentity{}, serviceError(401, "unauthorized: invalid jwt header")
	}
	var hdr struct {
		Alg string `json:"alg"`
		Kid string `json:"kid"`
		Typ string `json:"typ"`
	}
	if err := json.Unmarshal(headerBytes, &hdr); err != nil {
		return ExternalIdentity{}, serviceError(401, "unauthorized: invalid jwt header")
	}
	if hdr.Alg != "RS256" && hdr.Alg != "ES256" && hdr.Alg != "EdDSA" {
		return ExternalIdentity{}, serviceError(401, "unauthorized: unsupported jwt algorithm")
	}
	if strings.TrimSpace(hdr.Kid) == "" {
		return ExternalIdentity{}, serviceError(401, "unauthorized: jwt header missing kid")
	}
	entry, keyGen, keysetExpiresAt, err := resolveJWKSKey(ctx, cfg, client, cache, hdr.Kid)
	if err != nil {
		return ExternalIdentity{}, err
	}
	if entry.alg != "" && entry.alg != hdr.Alg {
		return ExternalIdentity{}, serviceError(401, "unauthorized: jwt algorithm mismatch with jwk")
	}
	sigBytes, err := base64.RawURLEncoding.DecodeString(parts[2])
	if err != nil {
		return ExternalIdentity{}, serviceError(401, "unauthorized: invalid jwt signature encoding")
	}
	signingInput := []byte(parts[0] + "." + parts[1])
	if err := verifyJWSSignature(hdr.Alg, entry.pub, signingInput, sigBytes); err != nil {
		return ExternalIdentity{}, serviceError(401, "unauthorized: invalid jwt signature")
	}

	payloadBytes, err := base64.RawURLEncoding.DecodeString(parts[1])
	if err != nil {
		return ExternalIdentity{}, serviceError(401, "unauthorized: invalid jwt payload")
	}
	var claims struct {
		Iss           string          `json:"iss"`
		Sub           string          `json:"sub"`
		Aud           json.RawMessage `json:"aud"`
		Exp           *float64        `json:"exp"`
		Nbf           *float64        `json:"nbf"`
		ClientID      string          `json:"client_id"`
		Azp           string          `json:"azp"`
		Act           *struct {
			Sub string `json:"sub"`
		} `json:"act"`
		Email         *string         `json:"email"`
		EmailVerified bool            `json:"email_verified"`
		Name          string          `json:"name"`
		Username      string          `json:"preferred_username"`
		GivenName     string          `json:"given_name"`
		FamilyName    string          `json:"family_name"`
	}
	if err := json.Unmarshal(payloadBytes, &claims); err != nil {
		return ExternalIdentity{}, serviceError(401, "unauthorized: invalid jwt claims")
	}
	now := float64(time.Now().Unix())
	if claims.Exp == nil || *claims.Exp <= now {
		return ExternalIdentity{}, serviceError(401, "unauthorized: jwt is expired")
	}
	if claims.Nbf != nil && *claims.Nbf > now {
		return ExternalIdentity{}, serviceError(401, "unauthorized: jwt is not yet valid")
	}
	if cfg.Issuer == "" || claims.Iss != cfg.Issuer {
		return ExternalIdentity{}, serviceError(401, "unauthorized: jwt issuer mismatch")
	}
	audList, err := parseJWTAudience(claims.Aud)
	if err != nil {
		return ExternalIdentity{}, serviceError(401, "unauthorized: invalid jwt audience")
	}
	if cfg.Audience == "" || !containsString(audList, cfg.Audience) {
		return ExternalIdentity{}, serviceError(401, "unauthorized: jwt audience mismatch")
	}
	sub := strings.TrimSpace(claims.Sub)
	if sub == "" {
		return ExternalIdentity{}, serviceError(401, "unauthorized: jwt missing subject")
	}
	actorID := ""
	if claims.Act != nil {
		actorID = strings.TrimSpace(claims.Act.Sub)
	}
	clientID := strings.TrimSpace(claims.ClientID)
	if clientID == "" {
		clientID = strings.TrimSpace(claims.Azp)
	}
	if clientID == "" {
		clientID = strings.TrimSpace(cfg.ClientID)
	}
	if clientID == "" {
		return ExternalIdentity{}, serviceError(401, "unauthorized: jwt missing client id")
	}
	email, name, hasProfileName := resolveProfileClaims(claims.Name, claims.Username, claims.GivenName, claims.FamilyName, claims.Email, claims.EmailVerified, sub)
	identity := ExternalIdentity{
		Provider:       "jwks",
		ExternalUserID: sub,
		ClientID:       clientID,
		Issuer:         "",
		Email:          email,
		DisplayName:    name,
		HasProfileName: hasProfileName,
		Active:         true,
		TokenClientID:  clientID,
		TokenAudience:  cfg.Audience,
		ActorID:        actorID,
	}
	if cache != nil && !keysetExpiresAt.IsZero() {
		expTime := time.Unix(int64(*claims.Exp), 0)
		cacheExp := nowTime.Add(verifiedTokenCacheMaxTTL)
		if expTime.Before(cacheExp) {
			cacheExp = expTime
		}
		if keysetExpiresAt.Before(cacheExp) {
			cacheExp = keysetExpiresAt
		}
		if nowTime.Before(cacheExp) {
			cache.mu.Lock()
			if cache.generation == keyGen {
				if cache.tokens == nil {
					cache.tokens = make(map[[32]byte]verifiedTokenEntry)
				}
				if len(cache.tokens) >= maxVerifiedTokenCacheEntries {
					for k, v := range cache.tokens {
						if !nowTime.Before(v.expiresAt) {
							delete(cache.tokens, k)
						}
					}
					if len(cache.tokens) >= maxVerifiedTokenCacheEntries {
						clear(cache.tokens)
					}
				}
				cache.tokens[tokenDigest] = verifiedTokenEntry{identity: identity, expiresAt: cacheExp}
			}
			cache.mu.Unlock()
		}
	}
	return identity, nil
}

func resolveJWKSKey(ctx context.Context, cfg JWTConfig, client *http.Client, cache *jwksCache, kid string) (jwksEntry, uint64, time.Time, error) {
	ttl := time.Duration(cfg.JWKSCacheTTLSeconds) * time.Second
	if ttl <= 0 {
		ttl = 300 * time.Second
	}
	maxStale := 3 * ttl
	if maxStale < 15*time.Minute {
		maxStale = 15 * time.Minute
	}

	now := time.Now()
	cache.mu.RLock()
	age := now.Sub(cache.fetchedAt)
	fresh := !cache.fetchedAt.IsZero() && age < ttl
	withinStaleWindow := !cache.fetchedAt.IsZero() && age < maxStale
	entry, ok := cache.keys[kid]
	gen := cache.generation
	fetchedAt := cache.fetchedAt
	negExpiry, isNegCached := cache.unknownKids[kid]
	canRefresh := cache.lastRefresh.IsZero() || now.Sub(cache.lastRefresh) >= 5*time.Second
	cache.mu.RUnlock()

	if fresh && ok {
		return entry, gen, fetchedAt.Add(ttl), nil
	}
	if !ok && fresh && isNegCached && now.Before(negExpiry) {
		return jwksEntry{}, 0, time.Time{}, serviceError(401, "unauthorized: unknown jwt key id")
	}
	if (!fresh || !ok) && canRefresh {
		if err := refreshJWKS(ctx, cfg, client, cache, kid, ttl); err != nil {
			if ok && withinStaleWindow {
				log.Printf("jwks: refresh failed for kid=%s, using stale cached key (age=%s): %v", kid, age.Round(time.Second), err)
				return entry, gen, time.Time{}, nil
			}
			return jwksEntry{}, 0, time.Time{}, err
		}
		cache.mu.RLock()
		entry, ok = cache.keys[kid]
		gen = cache.generation
		fetchedAt = cache.fetchedAt
		cache.mu.RUnlock()
		if !ok {
			cache.mu.Lock()
			if cache.unknownKids == nil {
				cache.unknownKids = make(map[string]time.Time)
			}
			if len(cache.unknownKids) >= 256 {
				cutoff := time.Now()
				for k, exp := range cache.unknownKids {
					if !cutoff.Before(exp) {
						delete(cache.unknownKids, k)
					}
				}
			}
			if len(cache.unknownKids) < 512 {
				cache.unknownKids[kid] = time.Now().Add(unknownKidNegativeTTL)
			}
			cache.mu.Unlock()
		}
	} else if !fresh && ok && withinStaleWindow {
		return entry, gen, time.Time{}, nil
	} else if !fresh {
		return jwksEntry{}, 0, time.Time{}, serviceError(503, "unavailable: jwks refresh in backoff")
	}
	if !ok {
		return jwksEntry{}, 0, time.Time{}, serviceError(401, "unauthorized: unknown jwt key id")
	}
	return entry, gen, fetchedAt.Add(ttl), nil
}

func refreshJWKS(ctx context.Context, cfg JWTConfig, client *http.Client, cache *jwksCache, kid string, ttl time.Duration) error {
	cache.refreshMu.Lock()
	defer cache.refreshMu.Unlock()

	cache.mu.RLock()
	fresh := !cache.fetchedAt.IsZero() && time.Since(cache.fetchedAt) < ttl
	_, ok := cache.keys[kid]
	recentlyRefreshed := !cache.lastRefresh.IsZero() && time.Since(cache.lastRefresh) < 5*time.Second
	cache.mu.RUnlock()
	if fresh && ok {
		return nil
	}
	if recentlyRefreshed {
		if fresh {
			return serviceError(401, "unauthorized: unknown jwt key id")
		}
		return serviceError(503, "unavailable: jwks refresh in backoff")
	}

	cache.mu.Lock()
	cache.lastRefresh = time.Now()
	cache.mu.Unlock()

	req, err := http.NewRequestWithContext(ctx, "GET", cfg.JWKSURL, nil)
	if err != nil {
		return serviceError(503, "unavailable: invalid jwks request")
	}
	resp, err := client.Do(req)
	if err != nil {
		return serviceError(503, "unavailable: jwks endpoint is unavailable")
	}
	defer resp.Body.Close()
	if resp.StatusCode < 200 || resp.StatusCode >= 300 {
		return serviceError(503, "unavailable: jwks endpoint returned error")
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 262145))
	if err != nil || len(body) > 262144 {
		return serviceError(503, "unavailable: jwks response is too large")
	}
	var doc jwkDocument
	if err := json.Unmarshal(body, &doc); err != nil {
		return serviceError(503, "unavailable: jwks response was invalid")
	}
	parsed := make(map[string]jwksEntry, len(doc.Keys))
	seenKids := make(map[string]bool, len(doc.Keys))
	duplicateKids := make(map[string]bool)
	for _, k := range doc.Keys {
		if k.Kid == "" || (k.Use != "" && k.Use != "sig") {
			continue
		}
		if duplicateKids[k.Kid] {
			continue
		}
		if seenKids[k.Kid] {
			delete(parsed, k.Kid)
			duplicateKids[k.Kid] = true
			log.Printf("jwks: ignoring duplicate kid=%s", k.Kid)
			continue
		}
		seenKids[k.Kid] = true
		if pub, err := parseJWK(k); err == nil {
			parsed[k.Kid] = jwksEntry{pub: pub, alg: strings.TrimSpace(k.Alg)}
		}
	}
	cache.mu.Lock()
	cache.generation++
	cache.keys = parsed
	cache.unknownKids = nil
	cache.tokens = nil
	now := time.Now()
	cache.fetchedAt = now
	cache.lastRefresh = now
	cache.mu.Unlock()
	return nil
}

func parseJWK(k jwkKey) (crypto.PublicKey, error) {
	alg := strings.TrimSpace(k.Alg)
	switch k.Kty {
	case "RSA":
		if alg != "" && alg != "RS256" {
			return nil, fmt.Errorf("unsupported rsa jwk alg")
		}
		nb, err := base64.RawURLEncoding.DecodeString(k.N)
		if err != nil || len(nb) == 0 {
			return nil, fmt.Errorf("invalid rsa modulus")
		}
		eb, err := base64.RawURLEncoding.DecodeString(k.E)
		if err != nil || len(eb) == 0 {
			return nil, fmt.Errorf("invalid rsa exponent")
		}
		n := new(big.Int).SetBytes(nb)
		eBig := new(big.Int).SetBytes(eb)
		if !eBig.IsInt64() {
			return nil, fmt.Errorf("invalid rsa exponent")
		}
		e := eBig.Int64()
		if e <= 1 || e%2 == 0 || n.BitLen() < 2048 {
			return nil, fmt.Errorf("unsafe rsa key")
		}
		return &rsa.PublicKey{N: n, E: int(e)}, nil
	case "EC":
		if alg != "" && alg != "ES256" {
			return nil, fmt.Errorf("unsupported ec jwk alg")
		}
		if k.Crv != "P-256" {
			return nil, fmt.Errorf("unsupported ec curve")
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil {
			return nil, fmt.Errorf("invalid ec x")
		}
		yb, err := base64.RawURLEncoding.DecodeString(k.Y)
		if err != nil {
			return nil, fmt.Errorf("invalid ec y")
		}
		x := new(big.Int).SetBytes(xb)
		y := new(big.Int).SetBytes(yb)
		if !elliptic.P256().IsOnCurve(x, y) {
			return nil, fmt.Errorf("ec point not on P-256")
		}
		return &ecdsa.PublicKey{Curve: elliptic.P256(), X: x, Y: y}, nil
	case "OKP":
		if alg != "" && alg != "EdDSA" {
			return nil, fmt.Errorf("unsupported okp jwk alg")
		}
		if k.Crv != "Ed25519" {
			return nil, fmt.Errorf("unsupported okp curve")
		}
		xb, err := base64.RawURLEncoding.DecodeString(k.X)
		if err != nil || len(xb) != ed25519.PublicKeySize {
			return nil, fmt.Errorf("invalid ed25519 key")
		}
		return ed25519.PublicKey(xb), nil
	default:
		return nil, fmt.Errorf("unsupported kty")
	}
}

func verifyJWSSignature(alg string, pub crypto.PublicKey, signingInput, sig []byte) error {
	switch alg {
	case "RS256":
		rsaPub, ok := pub.(*rsa.PublicKey)
		if !ok {
			return fmt.Errorf("key type mismatch")
		}
		h := sha256.Sum256(signingInput)
		return rsa.VerifyPKCS1v15(rsaPub, crypto.SHA256, h[:], sig)
	case "ES256":
		ecPub, ok := pub.(*ecdsa.PublicKey)
		if !ok || len(sig) != 64 {
			return fmt.Errorf("key type or signature length mismatch")
		}
		h := sha256.Sum256(signingInput)
		r := new(big.Int).SetBytes(sig[:32])
		s := new(big.Int).SetBytes(sig[32:])
		if !ecdsa.Verify(ecPub, h[:], r, s) {
			return fmt.Errorf("ecdsa verify failed")
		}
		return nil
	case "EdDSA":
		edPub, ok := pub.(ed25519.PublicKey)
		if !ok {
			return fmt.Errorf("key type mismatch")
		}
		if !ed25519.Verify(edPub, signingInput, sig) {
			return fmt.Errorf("ed25519 verify failed")
		}
		return nil
	default:
		return fmt.Errorf("unsupported alg")
	}
}

func parseJWTAudience(raw json.RawMessage) ([]string, error) {
	if len(raw) == 0 || string(raw) == "null" {
		return nil, nil
	}
	var single string
	if err := json.Unmarshal(raw, &single); err == nil {
		return []string{single}, nil
	}
	var many []string
	if err := json.Unmarshal(raw, &many); err == nil {
		return many, nil
	}
	return nil, fmt.Errorf("invalid aud")
}

func containsString(list []string, target string) bool {
	for _, item := range list {
		if item == target {
			return true
		}
	}
	return false
}

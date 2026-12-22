package grant

import (
	"context"
	"encoding/json"
	"fmt"
	"net"
	"net/url"
	"os"
	"strings"
	"time"

	"github.com/mrchypark/rhiza"
)

// Vacancy is observational. The namespace must be reserved to one offline
// migration actor; neither List nor the local pending marker fences other writers.
func restoreNamespaceEmpty(ctx context.Context, c rhiza.Config) error {
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	occupied := func(name string) bool {
		return name == c.ObjStorePrefix || strings.HasPrefix(name, c.ObjStorePrefix+"/")
	}
	// Do not expose SDK errors: they can contain signed URLs and credentials.
	failure := func() error {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		return fmt.Errorf("restore object namespace listing failed (%s)", c.ObjStoreProvider)
	}
	var err error
	switch c.ObjStoreProvider {
	case "s3":
		err = restoreNamespaceEmptyS3(ctx, c, occupied, failure)
	case "gcs":
		err = restoreNamespaceEmptyGCS(ctx, c, occupied, failure)
	case "azure":
		err = restoreNamespaceEmptyAzure(ctx, c, occupied, failure)
	default:
		return fmt.Errorf("unsupported restore object storage provider")
	}
	if err != nil {
		return err
	}
	if ctx.Err() != nil {
		return ctx.Err()
	}
	return nil
}

func restoreGCSEmulatorPreflight(c rhiza.Config) error {
	emulator := os.Getenv("STORAGE_EMULATOR_HOST")
	if emulator == "" {
		return nil
	}
	if !strings.Contains(emulator, "://") {
		emulator = "http://" + emulator
	}
	u, err := url.Parse(emulator)
	if err != nil || (u.Scheme != "http" && u.Scheme != "https") || net.ParseIP(u.Hostname()) == nil || !net.ParseIP(u.Hostname()).IsLoopback() || u.Port() == "" || u.User != nil || u.RawQuery != "" || u.Fragment != "" || (u.Path != "" && u.Path != "/") {
		return fmt.Errorf("GCS restore emulator must use an explicit loopback origin")
	}
	raw := []byte(c.ObjStoreServiceAccount)
	if len(raw) == 0 {
		raw, err = os.ReadFile(os.Getenv("GOOGLE_APPLICATION_CREDENTIALS"))
		if err != nil {
			return fmt.Errorf("GCS restore emulator requires disposable ADC")
		}
	}
	var account struct {
		Type     string `json:"type"`
		TokenURI string `json:"token_uri"`
	}
	if len(raw) > 1<<20 || json.Unmarshal(raw, &account) != nil || account.Type != "service_account" {
		return fmt.Errorf("GCS restore emulator requires disposable service-account ADC")
	}
	token, err := url.Parse(account.TokenURI)
	if err != nil || token.Scheme != u.Scheme || token.Host != u.Host || token.Path != "/token" || token.User != nil || token.RawQuery != "" || token.Fragment != "" {
		return fmt.Errorf("GCS restore emulator ADC token URI must use the same loopback origin and /token")
	}
	return nil
}

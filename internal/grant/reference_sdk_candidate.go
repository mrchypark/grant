package grant

import (
	"errors"
	"github.com/mrchypark/rhiza/client"
)

// A diagnostic read cannot classify an original uncertain write as a rejection.
func (s *Store) referenceOutcomeUnknown(err error) bool {
	return s.cfg.Database.ReferenceSQL != nil && errors.Is(err, client.ErrOutcomeUnknown)
}

// Stage A only: root go.mod pins the publicly accessible candidate pseudoversion,
// not a stable release. This copies no wire protocol or recovery implementation.
func openReferenceEngine(c referenceSQLConfig, security SecurityConfig) (referenceEngine, error) {
	token, err := c.loadSQLCredential(security)
	if err != nil {
		return nil, err
	}
	return client.NewManagedBearer([]string{c.ServiceURL}, token, nil, c.RequestTimeout)
}

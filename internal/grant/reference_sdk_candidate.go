package grant

import "github.com/mrchypark/rhiza/client"

// Stage A only: root go.mod pins the publicly accessible candidate pseudoversion,
// not a stable release. This copies no wire protocol or recovery implementation.
func openReferenceEngine(c referenceSQLConfig, security SecurityConfig) (referenceEngine, error) {
	token, err := c.loadSQLCredential(security)
	if err != nil {
		return nil, err
	}
	return client.NewManagedBearer([]string{c.ServiceURL}, token, nil, c.RequestTimeout)
}

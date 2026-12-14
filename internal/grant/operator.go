package grant

import (
	"fmt"
	"net/http"

	"github.com/mrchypark/rhiza"
)

// OperatorHandler is only the native recovery and membership surface.
func (s *Store) OperatorHandler() (http.Handler, error) {
	direct, ok := s.db.(*rhiza.DB)
	if !ok {
		return nil, fmt.Errorf("direct Rhiza voter required for operator listener")
	}
	return direct.OperatorHandler(), nil
}

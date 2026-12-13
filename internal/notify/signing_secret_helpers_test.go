// ABOUTME: Test helpers for encrypted webhook signing secrets: the tests' key source and channel creation.
// ABOUTME: In package notify so the package's own tests and the notify_test package share them.
package notify

import (
	"context"
	"encoding/json"

	"github.com/google/uuid"

	generated "github.com/scarson/cvert-ops/internal/store/generated"
	"github.com/scarson/cvert-ops/internal/testutil"
)

// SecretKey is the key the notify tests encrypt signing secrets with.
var SecretKey = [32]byte{0x01, 0x02, 0x03, 0x04, 0x05, 0x06, 0x07, 0x08}

// SecretKeys is the key source the notify tests deliver with: SecretKey, and no
// previous key.
func SecretKeys() (current, previous [32]byte) {
	return SecretKey, [32]byte{}
}

// CreateChannel creates a channel as the API does: a webhook channel gets a new
// signing secret, stored encrypted with SecretKey. It returns the created row and
// the plaintext secret, which is empty for other channel types.
func CreateChannel(s *testutil.TestDB, ctx context.Context, orgID uuid.UUID, name, chanType string, config json.RawMessage) (*generated.CreateNotificationChannelRow, string, error) {
	id := uuid.New()
	var secret string
	var secretEnc []byte
	if chanType == "webhook" {
		var err error
		secret, secretEnc, err = NewSigningSecret(SecretKey, id)
		if err != nil {
			return nil, "", err
		}
	}
	row, err := s.CreateNotificationChannel(ctx, orgID, id, name, chanType, config, secretEnc)
	if err != nil {
		return nil, "", err
	}
	return row, secret, nil
}

// Package grants remembers who got extra time to set up two-factor authentication.
package grants

import (
	"fmt"
	"strconv"
	"time"

	"github.com/mattermost/mattermost/server/public/model"
)

// Duration is how long a grant lasts.
const Duration = 24 * time.Hour

const keyPrefix = "grant_"

// KV is the part of the plugin API that the store needs.
type KV interface {
	KVGet(key string) ([]byte, *model.AppError)
	KVSetWithOptions(key string, value []byte, options model.PluginKVSetOptions) (bool, *model.AppError)
}

type Store struct {
	kv KV
}

func NewStore(kv KV) *Store {
	return &Store{kv: kv}
}

// Give lets the user in from now on, until Duration is over. A second grant starts again from now.
func (s *Store) Give(userID string) error {
	until := strconv.FormatInt(time.Now().Add(Duration).UnixMilli(), 10)

	_, appErr := s.kv.KVSetWithOptions(keyPrefix+userID, []byte(until), model.PluginKVSetOptions{
		ExpireInSeconds: int64(Duration / time.Second),
	})
	if appErr != nil {
		return fmt.Errorf("save extra time: %w", appErr)
	}

	return nil
}

// Until returns when the user's extra time ends, or the zero time if there is none.
func (s *Store) Until(userID string) (time.Time, error) {
	raw, appErr := s.kv.KVGet(keyPrefix + userID)
	if appErr != nil {
		return time.Time{}, fmt.Errorf("read extra time: %w", appErr)
	}

	if raw == nil {
		return time.Time{}, nil
	}

	millis, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("the extra time is damaged: %w", err)
	}

	return time.UnixMilli(millis), nil
}

package enforcer

import (
	"context"
	"time"

	"github.com/mattermost/mattermost/server/public/model"

	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/sessions"
)

//go:generate go tool mockgen -destination interfaces_mocks_test.go -package enforcer_test -source=interfaces.go -exclude_interfaces Server

// Server is the part of the plugin API that the enforcer needs.
type Server interface {
	GetConfig() *model.Config
	GetUsers(options *model.UserGetOptions) ([]*model.User, *model.AppError)
	RevokeSession(sessionID string) *model.AppError
	KVGet(key string) ([]byte, *model.AppError)
	KVDelete(key string) *model.AppError
	KVCompareAndSet(key string, oldValue, newValue []byte) (bool, *model.AppError)
	LogWarn(msg string, keyValuePairs ...any)
	LogError(msg string, keyValuePairs ...any)
}

type Sessions interface {
	List(ctx context.Context, userIDs []string) ([]sessions.Session, error)
}

type Grants interface {
	// Until returns when the user's extra time ends, or the zero time if there is none.
	Until(userID string) (time.Time, error)
}

type Reminders interface {
	// Remind sends the user a message, at most once a day. The deadline is the zero time if there is none.
	Remind(user *model.User, deadline time.Time) error
	// RemindNow does not wait for a day to pass. It returns false if the user got a message just now.
	RemindNow(user *model.User, deadline time.Time) (bool, error)
}

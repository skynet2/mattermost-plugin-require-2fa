package command

import (
	"context"

	"github.com/mattermost/mattermost/server/public/model"

	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/enforcer"
)

//go:generate go tool mockgen -destination interfaces_mocks_test.go -package command_test -source=interfaces.go -exclude_interfaces Server

type Enforcer interface {
	// Enforces is false in remind mode, where nobody is blocked.
	Enforces() bool
	Without2FA(ctx context.Context) ([]enforcer.Person, error)
	RemindEveryone(ctx context.Context) (enforcer.Report, error)
	RemindUsers(ctx context.Context, users []*model.User) (enforcer.Report, error)
}

type Grants interface {
	Give(userID string) error
}

// Server is the part of the plugin API that the command needs.
type Server interface {
	GetUsersByUsernames(usernames []string) ([]*model.User, *model.AppError)
	HasPermissionTo(userID string, permission *model.Permission) bool
	LogInfo(msg string, keyValuePairs ...any)
	LogError(msg string, keyValuePairs ...any)
}

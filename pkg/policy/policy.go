// Package policy decides who must not use the server without two-factor authentication.
package policy

import (
	"fmt"
	"strconv"
	"strings"
	"time"
	"unicode"

	"github.com/mattermost/mattermost/server/public/model"
)

const (
	ModeRemind  = "remind"
	ModeEnforce = "enforce"

	maxGraceHours = 10 * 365 * 24
)

type Settings struct {
	// Enforce is false in remind mode, where nobody is blocked.
	Enforce bool
	// Grace is the time people have to turn 2FA on.
	Grace time.Duration
	// Allowed holds the lowercase usernames that are never blocked.
	Allowed map[string]bool
}

// Parse reads the settings as an administrator types them.
func Parse(mode, graceHours, allowed string) (Settings, error) {
	if mode != ModeRemind && mode != ModeEnforce {
		return Settings{}, fmt.Errorf(
			"the setting Mode must be %q or %q, got %q",
			ModeRemind,
			ModeEnforce,
			mode,
		)
	}

	hours, err := strconv.Atoi(graceHours)
	if err != nil || hours < 0 || hours > maxGraceHours {
		return Settings{}, fmt.Errorf(
			"GraceHours must be a whole number from 0 to %d, got %q", maxGraceHours, graceHours,
		)
	}

	names := strings.FieldsFunc(allowed, func(r rune) bool {
		return r == ',' || unicode.IsSpace(r)
	})

	settings := Settings{
		Enforce: mode == ModeEnforce,
		Grace:   time.Duration(hours) * time.Hour,
		Allowed: make(map[string]bool, len(names)),
	}
	for _, name := range names {
		settings.Allowed[strings.ToLower(strings.TrimPrefix(name, "@"))] = true
	}

	return settings, nil
}

// Blocks reports whether user must be kept out.
func (s Settings) Blocks(user *model.User, start, now time.Time) bool {
	return s.Enforce && Lacks2FA(user) && !s.Allows(user) && !now.Before(s.BlockedFrom(user, start))
}

// Allows reports whether the settings exempt user from the rule.
func (s Settings) Allows(user *model.User) bool {
	return s.Allowed[strings.ToLower(user.Username)]
}

// BlockedFrom returns when the grace period of user ends. It runs from the creation of the account, or from
// start for accounts that are older than the enforcement itself.
func (s Settings) BlockedFrom(user *model.User, start time.Time) time.Time {
	begin := time.UnixMilli(user.CreateAt)
	if begin.Before(start) {
		begin = start
	}

	return begin.Add(s.Grace)
}

// Lacks2FA reports whether user could turn 2FA on and has not done it.
func Lacks2FA(user *model.User) bool {
	return !user.MfaActive && !user.IsBot && canTurnOn2FA(user)
}

// canTurnOn2FA is false for single sign-on accounts: the server does not let them turn 2FA on.
func canTurnOn2FA(user *model.User) bool {
	switch user.AuthService {
	case "", model.UserAuthServiceEmail, model.UserAuthServiceLdap:
		return true
	default:
		return false
	}
}

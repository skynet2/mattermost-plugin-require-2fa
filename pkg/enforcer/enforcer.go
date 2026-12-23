// Package enforcer refuses logins and ends sessions of people without two-factor authentication.
package enforcer

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"strconv"
	"sync/atomic"
	"time"

	"github.com/mattermost/mattermost/server/public/model"

	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/policy"
	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/sessions"
)

const (
	sweepInterval = 5 * time.Minute
	usersPerPage  = 200
	startKey      = "enforced_since"

	refusal = "Two-factor authentication is required. Ask a system administrator to let you in to set it up."
)

var (
	// Err2FAOff means that nobody can set up 2FA, so nobody is blocked.
	Err2FAOff = errors.New("ServiceSettings.EnableMultifactorAuthentication is off, so nobody is blocked")

	errNoConfig = errors.New("the server settings cannot be read")
)

type Enforcer struct {
	server   Server
	sessions Sessions
	grants   Grants
	settings func() policy.Settings
	wake     chan struct{}
	start    atomic.Pointer[time.Time]
}

// Person is someone without 2FA who could turn it on.
type Person struct {
	Username string
	// Allowed people are never blocked. BlockedFrom is not set for them.
	Allowed     bool
	BlockedFrom time.Time
}

func New(server Server, sessions Sessions, grants Grants, settings func() policy.Settings) *Enforcer {
	return &Enforcer{
		server:   server,
		sessions: sessions,
		grants:   grants,
		settings: settings,
		wake:     make(chan struct{}, 1),
	}
}

// CheckLogin returns the reason to refuse the login, or nothing to allow it. It allows the login when it
// cannot decide.
func (e *Enforcer) CheckLogin(user *model.User) string {
	blocks, err := e.rule()
	if err != nil {
		e.server.LogError("Cannot check 2FA, login allowed", "error", err.Error())
		return ""
	}

	if !blocks(user) || e.hasGrant(user) {
		return ""
	}

	e.server.LogWarn("Login refused, the user has no 2FA", "username", user.Username)

	return refusal
}

// Without2FA lists the active people who can turn 2FA on and have not done it.
func (e *Enforcer) Without2FA(ctx context.Context) ([]Person, error) {
	if err := e.check2FAOn(); err != nil {
		return nil, err
	}

	start, err := e.startTime()
	if err != nil {
		return nil, err
	}

	settings := e.settings()

	var people []Person

	for page := 0; ctx.Err() == nil; page++ {
		users, appErr := e.server.GetUsers(
			&model.UserGetOptions{Active: true, Page: page, PerPage: usersPerPage},
		)
		if appErr != nil {
			return nil, fmt.Errorf("read users: %w", appErr)
		}

		for _, user := range users {
			if !policy.Lacks2FA(user) {
				continue
			}

			if settings.Allows(user) {
				people = append(people, Person{Username: user.Username, Allowed: true})
				continue
			}

			from := settings.BlockedFrom(user, start)

			until, err := e.grants.Until(user.Id)
			if err != nil {
				return nil, err
			}

			if until.After(from) {
				from = until
			}

			people = append(people, Person{Username: user.Username, BlockedFrom: from})
		}

		if len(users) < usersPerPage {
			return people, nil
		}
	}

	return nil, ctx.Err()
}

// Run logs out blocked users at once, every few minutes and after Wake, until ctx is done.
func (e *Enforcer) Run(ctx context.Context) {
	ticker := time.NewTicker(sweepInterval)
	defer ticker.Stop()

	for ctx.Err() == nil {
		e.sweep(ctx)

		select {
		case <-ctx.Done():
		case <-ticker.C:
		case <-e.wake:
		}
	}
}

// Wake asks for a sweep soon. It never blocks.
func (e *Enforcer) Wake() {
	select {
	case e.wake <- struct{}{}:
	default:
	}
}

func (e *Enforcer) sweep(ctx context.Context) {
	defer e.logPanic()

	failures := 0

	for page := 0; ctx.Err() == nil; page++ {
		// Ask again for every page: an administrator can turn 2FA off during a long sweep.
		blocks, err := e.rule()
		if err != nil {
			e.server.LogError("Cannot check 2FA, nobody is logged out", "error", err.Error())
			return
		}

		users, appErr := e.server.GetUsers(
			&model.UserGetOptions{Active: true, Page: page, PerPage: usersPerPage},
		)
		if appErr != nil {
			e.server.LogError("Cannot read a page of users", "error", appErr.Error())

			failures++
			if failures == 2 {
				return
			}

			continue
		}

		failures = 0

		e.logOut(ctx, users, blocks)

		if len(users) < usersPerPage {
			return
		}
	}
}

func (e *Enforcer) logOut(ctx context.Context, users []*model.User, blocks func(*model.User) bool) {
	var blocked []*model.User

	var ids []string

	for _, user := range users {
		if blocks(user) {
			blocked = append(blocked, user)
			ids = append(ids, user.Id)
		}
	}

	if len(blocked) == 0 {
		return
	}

	found, err := e.sessions.List(ctx, ids)
	if err != nil {
		e.server.LogError("Cannot read the sessions of a page of users", "error", err.Error())
		return
	}

	byUser := make(map[string][]sessions.Session, len(found))
	for _, session := range found {
		byUser[session.UserID] = append(byUser[session.UserID], session)
	}

	for _, user := range blocked {
		if open := byUser[user.Id]; len(open) > 0 && !e.hasGrant(user) {
			e.revoke(ctx, user, open)
		}
	}
}

func (e *Enforcer) revoke(ctx context.Context, user *model.User, open []sessions.Session) {
	ended := 0

	for _, session := range open {
		if ctx.Err() != nil {
			break
		}

		if appErr := e.server.RevokeSession(session.ID); appErr != nil {
			e.server.LogError("Cannot end a session", "username", user.Username, "error", appErr.Error())
			continue
		}

		ended++
	}

	if ended > 0 {
		e.server.LogWarn("Logged out, the user has no 2FA", "username", user.Username, "sessions", ended)
	}
}

// hasGrant reports whether an administrator gave the user extra time. A grant that cannot be read counts.
func (e *Enforcer) hasGrant(user *model.User) bool {
	until, err := e.grants.Until(user.Id)
	if err != nil {
		e.server.LogError(
			"Cannot check for extra time, the user is not blocked",
			"username",
			user.Username,
			"error",
			err.Error(),
		)

		return true
	}

	return time.Now().Before(until)
}

// rule returns the decision for the present moment, or an error if there is no basis for one.
func (e *Enforcer) rule() (func(*model.User) bool, error) {
	if err := e.check2FAOn(); err != nil {
		return nil, err
	}

	start, err := e.startTime()
	if err != nil {
		return nil, err
	}

	settings, now := e.settings(), time.Now()

	return func(user *model.User) bool {
		return settings.Blocks(user, start, now)
	}, nil
}

func (e *Enforcer) check2FAOn() error {
	config := e.server.GetConfig()
	if config == nil {
		return errNoConfig
	}

	// Config comes through gob, which turns a pointer to false into nil.
	if enabled := config.ServiceSettings.EnableMultifactorAuthentication; enabled == nil || !*enabled {
		return Err2FAOff
	}

	return nil
}

// startTime returns when enforcement began. The first call ever saves the current time, and that happens
// only while people can set up 2FA, so nobody loses grace time to a server that does not let them.
func (e *Enforcer) startTime() (time.Time, error) {
	if start := e.start.Load(); start != nil {
		return *start, nil
	}

	raw, appErr := e.server.KVGet(startKey)
	if appErr != nil {
		return time.Time{}, fmt.Errorf("read the start date: %w", appErr)
	}

	if raw == nil {
		raw = []byte(strconv.FormatInt(time.Now().UnixMilli(), 10))

		saved, appErr := e.server.KVCompareAndSet(startKey, nil, raw)
		if appErr != nil {
			return time.Time{}, fmt.Errorf("save the start date: %w", appErr)
		}

		if !saved {
			// Someone else saved it first.
			if raw, appErr = e.server.KVGet(startKey); appErr != nil {
				return time.Time{}, fmt.Errorf("read the start date: %w", appErr)
			}
		}
	}

	millis, err := strconv.ParseInt(string(raw), 10, 64)
	if err != nil {
		return time.Time{}, fmt.Errorf("the start date is damaged: %w", err)
	}

	start := time.UnixMilli(millis)
	e.start.Store(&start)

	return start, nil
}

func (e *Enforcer) logPanic() {
	if reason := recover(); reason != nil {
		e.server.LogError("Sweep failed", "error", fmt.Sprintf("panic: %v\n%s", reason, debug.Stack()))
	}
}

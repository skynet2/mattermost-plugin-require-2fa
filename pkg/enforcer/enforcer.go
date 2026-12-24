// Package enforcer refuses logins and ends sessions of people without two-factor authentication, or only
// reminds them to turn it on.
package enforcer

import (
	"context"
	"errors"
	"fmt"
	"runtime/debug"
	"slices"
	"strconv"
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
	server    Server
	sessions  Sessions
	grants    Grants
	reminders Reminders
	settings  func() policy.Settings
	wake      chan struct{}
}

// Person is someone without 2FA who could turn it on.
type Person struct {
	Username string
	// Allowed people are never blocked.
	Allowed bool
	// BlockedFrom is the zero time for allowed people, and for everyone in remind mode.
	BlockedFrom time.Time
}

// Report is the result of a reminder that an administrator asked for.
type Report struct {
	Sent    int
	Skipped []Skip
	// Unreached is how many people were left when the time ran out.
	Unreached int
}

type Skip struct {
	Username string
	Reason   Reason
}

// Reason tells an administrator why people got no message.
type Reason string

const (
	ReasonDeactivated  Reason = "deactivated"
	ReasonHas2FA       Reason = "already have 2FA"
	ReasonBot          Reason = "bots"
	ReasonSSO          Reason = "log in through single sign-on, so they cannot use 2FA here"
	ReasonAllowed      Reason = "on the allowed list"
	ReasonBlocked      Reason = "already blocked, so they cannot read it"
	ReasonJustReminded Reason = "a message was sent or tried in the last 5 minutes"
	ReasonFailed       Reason = "failed, the details are in the server log"

	reasonNone Reason = ""
)

func New(
	server Server,
	sessions Sessions,
	grants Grants,
	reminders Reminders,
	settings func() policy.Settings,
) *Enforcer {
	return &Enforcer{
		server:    server,
		sessions:  sessions,
		grants:    grants,
		reminders: reminders,
		settings:  settings,
		wake:      make(chan struct{}, 1),
	}
}

// Enforces is false in remind mode, where nobody is blocked.
func (e *Enforcer) Enforces() bool {
	return e.settings().Enforce
}

// SettingsChanged must be called after every change of the settings.
func (e *Enforcer) SettingsChanged() {
	// Not left to the sweep: the mode could be back to enforce before it runs.
	e.clearStart()
	e.Wake()
}

// CheckLogin returns the reason to refuse the login, or nothing to allow it. It allows the login when it
// cannot decide.
func (e *Enforcer) CheckLogin(user *model.User) string {
	settings := e.settings()
	if !settings.Enforce {
		return ""
	}

	start, err := e.startTime(settings)
	if err != nil {
		e.server.LogError("Cannot check 2FA, login allowed", "error", err.Error())
		return ""
	}

	if !settings.Blocks(user, start, time.Now()) || e.hasGrant(user) {
		return ""
	}

	e.server.LogWarn("Login refused, the user has no 2FA", "username", user.Username)

	return refusal
}

// Without2FA lists the active people who can turn 2FA on and have not done it.
func (e *Enforcer) Without2FA(ctx context.Context) ([]Person, error) {
	settings := e.settings()

	start, err := e.startTime(settings)
	if err != nil {
		return nil, err
	}

	users, err := e.usersWithout2FA(ctx)
	if err != nil {
		return nil, err
	}

	people := make([]Person, 0, len(users))

	for _, user := range users {
		if settings.Allows(user) {
			people = append(people, Person{Username: user.Username, Allowed: true})
			continue
		}

		from, err := e.deadline(user, settings, start)
		if err != nil {
			return nil, err
		}

		people = append(people, Person{Username: user.Username, BlockedFrom: from})
	}

	return people, nil
}

// RemindEveryone sends a message now to all active people who need 2FA. The report does not name the others.
func (e *Enforcer) RemindEveryone(ctx context.Context) (Report, error) {
	if err := e.check2FAOn(); err != nil {
		return Report{}, err
	}

	users, err := e.usersWithout2FA(ctx)
	if err != nil {
		return Report{}, err
	}

	settings := e.settings()

	return e.RemindUsers(ctx, slices.DeleteFunc(users, settings.Allows))
}

// RemindUsers sends a message now to those of the users who need 2FA, and reports why the others got none.
func (e *Enforcer) RemindUsers(ctx context.Context, users []*model.User) (Report, error) {
	settings := e.settings()

	start, err := e.startTime(settings)
	if err != nil {
		return Report{}, err
	}

	var report Report

	for i, user := range users {
		if ctx.Err() != nil {
			report.Unreached = len(users) - i
			break
		}

		reason := whyNot(user, settings)
		if reason == reasonNone {
			reason = e.remindOne(user, settings, start, e.reminders.RemindNow)
		}

		if reason == reasonNone {
			report.Sent++
			continue
		}

		report.Skipped = append(report.Skipped, Skip{Username: user.Username, Reason: reason})
	}

	return report, nil
}

// whyNot returns why the user does not need 2FA.
func whyNot(user *model.User, settings policy.Settings) Reason {
	switch {
	case user.DeleteAt != 0:
		return ReasonDeactivated
	case user.IsBot:
		return ReasonBot
	case user.MfaActive:
		return ReasonHas2FA
	case !policy.Lacks2FA(user):
		return ReasonSSO
	case settings.Allows(user):
		return ReasonAllowed
	default:
		return reasonNone
	}
}

func (e *Enforcer) usersWithout2FA(ctx context.Context) ([]*model.User, error) {
	var found []*model.User

	for page := 0; ctx.Err() == nil; page++ {
		users, appErr := e.server.GetUsers(
			&model.UserGetOptions{Active: true, Page: page, PerPage: usersPerPage},
		)
		if appErr != nil {
			return nil, fmt.Errorf("read users: %w", appErr)
		}

		for _, user := range users {
			if policy.Lacks2FA(user) {
				found = append(found, user)
			}
		}

		if len(users) < usersPerPage {
			return found, nil
		}
	}

	return nil, ctx.Err()
}

// Run logs out blocked users and sends reminders at once, every few minutes and after Wake, until ctx is done.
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

	e.clearStart()

	failures := 0

	for page := 0; ctx.Err() == nil; page++ {
		// Ask again for every page: an administrator can turn 2FA off during a long sweep.
		settings := e.settings()

		start, err := e.startTime(settings)
		if err != nil {
			e.server.LogError("Cannot check 2FA, nobody is logged out or reminded", "error", err.Error())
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

		e.logOut(ctx, users, settings, start)
		e.remind(ctx, users, settings, start)

		if len(users) < usersPerPage {
			return
		}
	}
}

func (e *Enforcer) logOut(
	ctx context.Context,
	users []*model.User,
	settings policy.Settings,
	start time.Time,
) {
	var blocked []*model.User

	var ids []string

	now := time.Now()

	for _, user := range users {
		if settings.Blocks(user, start, now) {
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
		// The mode can change to remind during a long sweep.
		if ctx.Err() != nil || !e.Enforces() {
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

// remind writes to everyone who can still turn 2FA on.
func (e *Enforcer) remind(
	ctx context.Context,
	users []*model.User,
	settings policy.Settings,
	start time.Time,
) {
	for _, user := range users {
		if ctx.Err() != nil {
			return
		}

		if whyNot(user, settings) != reasonNone {
			continue
		}

		e.remindOne(user, settings, start, func(user *model.User, deadline time.Time) (bool, error) {
			return true, e.reminders.Remind(user, deadline)
		})
	}
}

// remindOne returns why the user got no message. It only logs a failure, a panic too, so that the others
// still get theirs.
func (e *Enforcer) remindOne(
	user *model.User,
	settings policy.Settings,
	start time.Time,
	send func(user *model.User, deadline time.Time) (bool, error),
) Reason {
	result := ReasonFailed

	fail := func(reason string) {
		e.server.LogError("Cannot send a reminder", "username", user.Username, "error", reason)
	}

	func() {
		defer func() {
			if reason := recover(); reason != nil {
				fail(fmt.Sprintf("panic: %v\n%s", reason, debug.Stack()))
			}
		}()

		deadline, err := e.deadline(user, settings, start)
		if err != nil {
			fail(err.Error())
			return
		}

		if settings.Enforce && !time.Now().Before(deadline) {
			result = ReasonBlocked
			return
		}

		sent, err := send(user, deadline)

		switch {
		case err != nil:
			fail(err.Error())
		case sent:
			result = reasonNone
		default:
			result = ReasonJustReminded
		}
	}()

	return result
}

// deadline returns when the user is blocked, extra time included, or the zero time in remind mode.
func (e *Enforcer) deadline(user *model.User, settings policy.Settings, start time.Time) (time.Time, error) {
	if !settings.Enforce {
		return time.Time{}, nil
	}

	from := settings.BlockedFrom(user, start)

	until, err := e.grants.Until(user.Id)
	if err != nil {
		return time.Time{}, err
	}

	if until.After(from) {
		return until, nil
	}

	return from, nil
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

// startTime returns when enforcement began, or the zero time in remind mode. It fails while 2FA is off. The
// first call in enforce mode saves the current time, so the countdown never runs while people cannot set up
// 2FA.
func (e *Enforcer) startTime(settings policy.Settings) (time.Time, error) {
	if err := e.check2FAOn(); err != nil {
		return time.Time{}, err
	}

	if !settings.Enforce {
		return time.Time{}, nil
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

	return time.UnixMilli(millis), nil
}

// clearStart forgets the start in remind mode, so that enforcing again gives everyone the full time.
func (e *Enforcer) clearStart() {
	if e.Enforces() {
		return
	}

	if appErr := e.server.KVDelete(startKey); appErr != nil {
		e.server.LogError("Cannot clear the start date", "error", appErr.Error())
	}
}

func (e *Enforcer) logPanic() {
	if reason := recover(); reason != nil {
		e.server.LogError("Sweep failed", "error", fmt.Sprintf("panic: %v\n%s", reason, debug.Stack()))
	}
}

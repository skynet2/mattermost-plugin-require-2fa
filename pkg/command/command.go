// Package command implements the /2fa slash command.
package command

import (
	"context"
	"errors"
	"fmt"
	"math"
	"slices"
	"strings"
	"time"
	"unicode"

	"github.com/mattermost/mattermost/server/public/model"

	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/enforcer"
	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/policy"
)

const (
	trigger     = "2fa"
	description = "See who has no 2FA and remind people or give them time to set it up"
	maxListed   = 100

	helpText = "See who has no two-factor authentication and remind people or give them time to set it up.\n" +
		"* `/2fa list`: people without 2FA, and when each of them is blocked\n" +
		"* `/2fa remind`: send everyone without 2FA a message now\n" +
		"* `/2fa remind @user...`: send it only to these people\n" +
		"* `/2fa grant @user...`: let people in for 24 hours to set up 2FA\n" +
		"* `/2fa help`: this text"
	remindText  = "Remind mode is on, so nobody is blocked."
	failureText = "Something went wrong. The details are in the server log."
	offText     = "2FA is turned off on this server, so nobody is reminded or blocked. " +
		"Set `ServiceSettings.EnableMultifactorAuthentication` to `true` first."
)

type Handler struct {
	enforcer Enforcer
	grants   Grants
	server   Server
}

func NewHandler(enforcer Enforcer, grants Grants, server Server) *Handler {
	return &Handler{enforcer: enforcer, grants: grants, server: server}
}

// Definition describes the command and its autocomplete to the server.
func Definition() *model.Command {
	root := model.NewAutocompleteData(trigger, "[command]", description)
	root.RoleID = model.SystemAdminRoleId

	list := model.NewAutocompleteData("list", "", "List people without 2FA")
	list.RoleID = model.SystemAdminRoleId
	root.AddCommand(list)

	remind := model.NewAutocompleteData("remind", "", "Send people without 2FA a message now")
	remind.RoleID = model.SystemAdminRoleId
	remind.AddTextArgument("People, or nothing for everyone", "[@user...]", "")
	root.AddCommand(remind)

	grant := model.NewAutocompleteData("grant", "", "Let people in for 24 hours to set up 2FA")
	grant.RoleID = model.SystemAdminRoleId
	grant.AddTextArgument("People", "@user...", "")
	root.AddCommand(grant)

	return &model.Command{
		Trigger:          trigger,
		DisplayName:      "Require 2FA",
		Description:      description,
		AutoComplete:     true,
		AutoCompleteDesc: description,
		AutoCompleteHint: "[command]",
		AutocompleteData: root,
	}
}

// Execute runs the command typed by the user and returns the reply.
func (h *Handler) Execute(ctx context.Context, userID, text string) string {
	if !h.server.HasPermissionTo(userID, model.PermissionManageSystem) {
		return "Only system administrators can use this command."
	}

	words := strings.FieldsFunc(text, func(r rune) bool {
		return r == ',' || unicode.IsSpace(r)
	})
	if len(words) < 2 {
		return helpText
	}

	switch strings.ToLower(words[1]) {
	case "list":
		return h.list(ctx)
	case "remind":
		return h.remind(ctx, userID, words[2:])
	case "grant":
		return h.grant(userID, words[2:])
	default:
		return helpText
	}
}

func (h *Handler) list(ctx context.Context) string {
	people, err := h.enforcer.Without2FA(ctx)
	if errors.Is(err, enforcer.Err2FAOff) {
		return offText
	}

	if err != nil {
		h.server.LogError("Cannot list people without 2FA", "error", err.Error())
		return failureText
	}

	if len(people) == 0 {
		return "Everyone who can use 2FA has it."
	}

	var reply strings.Builder

	if !h.enforcer.Enforces() {
		reply.WriteString(remindText + "\n\n")
	}

	fmt.Fprintf(&reply, "People without 2FA: %d", len(people))

	for _, person := range people[:min(len(people), maxListed)] {
		fmt.Fprintf(&reply, "\n* %s%s", quote(person.Username), status(person))
	}

	if len(people) > maxListed {
		fmt.Fprintf(&reply, "\n\nand %d more", len(people)-maxListed)
	}

	return reply.String()
}

// grant changes nothing if one of the names is unknown.
func (h *Handler) grant(adminID string, args []string) string {
	if len(args) == 0 {
		return "Usage: `/2fa grant @user...`"
	}

	if !h.enforcer.Enforces() {
		return remindText + " Nothing was changed."
	}

	users, refusal := h.resolve(args)
	if refusal != "" {
		return refusal
	}

	replies := make([]string, len(users))
	for i, user := range users {
		replies[i] = h.grantOne(adminID, user)
	}

	return strings.Join(replies, "\n")
}

// remind sends nothing if one of the names is unknown.
func (h *Handler) remind(ctx context.Context, adminID string, args []string) string {
	send := h.enforcer.RemindEveryone

	if len(args) > 0 {
		users, refusal := h.resolve(args)
		if refusal != "" {
			return refusal
		}

		send = func(ctx context.Context) (enforcer.Report, error) {
			return h.enforcer.RemindUsers(ctx, users)
		}
	}

	report, err := send(ctx)
	if errors.Is(err, enforcer.Err2FAOff) {
		return offText
	}

	if err != nil {
		h.server.LogError("Cannot send reminders", "error", err.Error())
		return failureText
	}

	h.server.LogInfo("Reminders sent on demand", "sent", report.Sent, "requested_by", adminID)

	return describe(report)
}

// resolve returns each user once, in the order of the names, or a reply if a name is unknown.
func (h *Handler) resolve(args []string) ([]*model.User, string) {
	var usernames []string

	for _, arg := range args {
		username := strings.ToLower(strings.TrimPrefix(arg, "@"))
		if !slices.Contains(usernames, username) {
			usernames = append(usernames, username)
		}
	}

	users, appErr := h.server.GetUsersByUsernames(usernames)
	if appErr != nil {
		h.server.LogError("Cannot look up users", "error", appErr.Error())
		return nil, failureText
	}

	byName := make(map[string]*model.User, len(users))
	for _, user := range users {
		byName[user.Username] = user
	}

	ordered := make([]*model.User, len(usernames))

	for i, username := range usernames {
		if byName[username] == nil {
			return nil, fmt.Sprintf("No such user: %s. Nothing was changed or sent.", quote(username))
		}

		ordered[i] = byName[username]
	}

	return ordered, ""
}

func (h *Handler) grantOne(adminID string, user *model.User) string {
	name := quote(user.Username)

	if !policy.Lacks2FA(user) {
		return name + " already has 2FA or cannot use it. Nothing was changed."
	}

	if err := h.grants.Give(user.Id); err != nil {
		h.server.LogError("Cannot give extra time", "error", err.Error())
		return name + ": " + failureText
	}

	h.server.LogInfo("Extra time to set up 2FA", "username", user.Username, "granted_by", adminID)

	return name + " can log in for the next 24 hours to set up 2FA."
}

func describe(report enforcer.Report) string {
	if report.Sent == 0 && len(report.Skipped) == 0 && report.Unreached == 0 {
		return "Nobody needs a reminder."
	}

	var reply strings.Builder

	fmt.Fprintf(&reply, "Messages sent: %d", report.Sent)

	if len(report.Skipped) > 0 {
		reply.WriteString("\n\nNot sent:")
	}

	var reasons []enforcer.Reason

	names := map[enforcer.Reason][]string{}

	for _, skip := range report.Skipped {
		if names[skip.Reason] == nil {
			reasons = append(reasons, skip.Reason)
		}

		names[skip.Reason] = append(names[skip.Reason], quote(skip.Username))
	}

	for _, reason := range reasons {
		people := names[reason]
		fmt.Fprintf(&reply, "\n* %s: %s", reason, strings.Join(people[:min(len(people), maxListed)], " "))

		if len(people) > maxListed {
			fmt.Fprintf(&reply, " and %d more", len(people)-maxListed)
		}
	}

	if report.Unreached > 0 {
		fmt.Fprintf(
			&reply,
			"\n\n**Time ran out, %d more people were not checked.** Run the same command again now. "+
				"It skips people who got a message in the last 5 minutes.",
			report.Unreached,
		)
	}

	return reply.String()
}

func status(person enforcer.Person) string {
	if person.Allowed {
		return ": on the allowed list"
	}

	if person.BlockedFrom.IsZero() {
		return ""
	}

	left := time.Until(person.BlockedFrom)
	if left <= 0 {
		return ": blocked"
	}

	return fmt.Sprintf(": blocked in %.0f h", math.Ceil(left.Hours()))
}

func quote(username string) string {
	return "`@" + username + "`"
}

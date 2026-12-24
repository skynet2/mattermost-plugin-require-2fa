// Package command implements the /2fa slash command.
package command

import (
	"context"
	"errors"
	"fmt"
	"math"
	"strings"
	"time"
	"unicode"

	"github.com/mattermost/mattermost/server/public/model"

	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/enforcer"
	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/policy"
)

const (
	trigger     = "2fa"
	description = "See who has no 2FA and give people time to set it up"
	maxListed   = 100

	helpText = "See who has no two-factor authentication and give people time to set it up.\n" +
		"* `/2fa list`: people without 2FA, and when each of them is blocked\n" +
		"* `/2fa grant @user...`: let people in for 24 hours to set up 2FA\n" +
		"* `/2fa help`: this text"
	remindText  = "Remind mode is on, so nobody is blocked."
	failureText = "Something went wrong. The details are in the server log."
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
	case "grant":
		return h.grant(userID, words[2:])
	default:
		return helpText
	}
}

func (h *Handler) list(ctx context.Context) string {
	people, err := h.enforcer.Without2FA(ctx)
	if errors.Is(err, enforcer.Err2FAOff) {
		return "2FA is turned off on this server, so nobody is blocked. " +
			"Set `ServiceSettings.EnableMultifactorAuthentication` to `true` first."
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

	usernames := make([]string, len(args))
	for i, arg := range args {
		usernames[i] = strings.ToLower(strings.TrimPrefix(arg, "@"))
	}

	users, appErr := h.server.GetUsersByUsernames(usernames)
	if appErr != nil {
		h.server.LogError("Cannot give extra time", "error", appErr.Error())
		return failureText
	}

	byName := make(map[string]*model.User, len(users))
	for _, user := range users {
		byName[user.Username] = user
	}

	for _, username := range usernames {
		if byName[username] == nil {
			return fmt.Sprintf("No such user: %s. Nobody got extra time.", quote(username))
		}
	}

	replies := make([]string, len(usernames))
	for i, username := range usernames {
		replies[i] = h.grantOne(adminID, byName[username])
	}

	return strings.Join(replies, "\n")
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

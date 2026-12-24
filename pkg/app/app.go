// Package app connects the 2FA rule to the Mattermost server.
package app

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"runtime/debug"
	"strings"
	"sync/atomic"
	"time"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin"
	"github.com/mattermost/mattermost/server/public/pluginapi"

	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/command"
	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/enforcer"
	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/grants"
	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/policy"
	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/reminders"
	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/sessions"
)

const (
	commandTimeout = 15 * time.Second
	stopTimeout    = 5 * time.Second
)

type Plugin struct {
	plugin.MattermostPlugin

	settings atomic.Pointer[policy.Settings]
	running  atomic.Pointer[instance]
}

// instance is what exists between OnActivate and OnDeactivate.
type instance struct {
	enforcer *enforcer.Enforcer
	command  *command.Handler
	stop     func() error
}

// OnConfigurationChange keeps the last good settings if the new ones are invalid. The server calls it
// before OnActivate too, and logs the error.
func (p *Plugin) OnConfigurationChange() error {
	settings, err := p.loadSettings()
	if err != nil {
		return err
	}

	p.settings.Store(&settings)

	if running := p.running.Load(); running != nil {
		running.enforcer.SettingsChanged()
	}

	return nil
}

func (p *Plugin) OnActivate() error {
	if p.settings.Load() == nil {
		return errors.New("the plugin settings are missing or invalid, see the error above")
	}

	if err := p.API.RegisterCommand(command.Definition()); err != nil {
		return fmt.Errorf("register /2fa: %w", err)
	}

	database := pluginapi.NewClient(p.API, p.Driver).Store
	extraTime := grants.NewStore(p.API)
	rule := enforcer.New(
		p.API,
		sessions.NewStore(database),
		extraTime,
		reminders.New(p.API),
		func() policy.Settings {
			return *p.settings.Load()
		},
	)

	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})

	go func() {
		defer close(done)

		rule.Run(ctx)
	}()

	p.running.Store(&instance{
		enforcer: rule,
		command:  command.NewHandler(rule, extraTime, p.API),
		stop: func() error {
			cancel()

			select {
			case <-done:
				return database.Close()
			case <-time.After(stopTimeout):
				return errors.New("the sweep is still waiting for the server")
			}
		},
	})

	return nil
}

func (p *Plugin) OnDeactivate() error {
	running := p.running.Swap(nil)
	if running == nil {
		return nil
	}

	return running.stop()
}

// UserWillLogIn returns the reason to refuse the login, or nothing to allow it.
func (p *Plugin) UserWillLogIn(_ *plugin.Context, user *model.User) string {
	reason := ""

	p.guard("UserWillLogIn", func(running *instance) {
		reason = running.enforcer.CheckLogin(user)
	})

	return reason
}

func (p *Plugin) ExecuteCommand(
	_ *plugin.Context,
	args *model.CommandArgs,
) (*model.CommandResponse, *model.AppError) {
	response := &model.CommandResponse{
		ResponseType: model.CommandResponseTypeEphemeral,
		Text:         "Something went wrong. The details are in the server log.",
	}

	p.guard("ExecuteCommand", func(running *instance) {
		ctx, cancel := context.WithTimeout(context.Background(), commandTimeout)
		defer cancel()

		response.Text = running.command.Execute(ctx, args.UserId, args.Command)
	})

	return response, nil
}

// guard runs a hook while the plugin is active, and logs a panic instead of crashing.
func (p *Plugin) guard(hook string, run func(running *instance)) {
	defer func() {
		if reason := recover(); reason != nil {
			p.API.LogError(
				"Hook failed", "hook", hook, "error", fmt.Sprintf("panic: %v\n%s", reason, debug.Stack()),
			)
		}
	}()

	if running := p.running.Load(); running != nil {
		run(running)
	}
}

// loadSettings asks for raw JSON because the server library only logs decoding errors.
func (p *Plugin) loadSettings() (policy.Settings, error) {
	var raw map[string]json.RawMessage
	if err := p.API.LoadPluginConfiguration(&raw); err != nil {
		return policy.Settings{}, fmt.Errorf("read the plugin settings: %w", err)
	}

	if raw == nil {
		return policy.Settings{}, errors.New("the plugin settings cannot be read")
	}

	// The System Console can save a number as text. The server sends the keys in lower case.
	graceHours := strings.Trim(string(raw["gracehours"]), `"`)

	mode := policy.ModeRemind
	if value, ok := raw["mode"]; ok {
		if err := json.Unmarshal(value, &mode); err != nil {
			return policy.Settings{}, fmt.Errorf("the setting Mode must be text: %w", err)
		}
	}

	var allowed string
	if names, ok := raw["allowedusernames"]; ok {
		if err := json.Unmarshal(names, &allowed); err != nil {
			return policy.Settings{}, fmt.Errorf("AllowedUsernames must be text: %w", err)
		}
	}

	return policy.Parse(mode, graceHours, allowed)
}

package app_test

import (
	"encoding/json"
	"testing"
	"testing/synctest"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin"
	"github.com/mattermost/mattermost/server/public/plugin/plugintest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/app"
)

var (
	anna  = &model.User{Id: "id-anna", Username: "anna"}
	oleh  = &model.User{Id: "id-oleh", Username: "oleh"}
	maria = &model.User{Id: "id-maria", Username: "maria", MfaActive: true}
)

func newPlugin(t *testing.T) (*app.Plugin, *plugintest.API) {
	api := &plugintest.API{}
	t.Cleanup(func() { api.AssertExpectations(t) })

	p := &app.Plugin{}
	p.SetAPI(api)
	p.SetDriver(&plugintest.Driver{})

	return p, api
}

// serveSettings makes the server answer the next request for settings with raw JSON.
func serveSettings(t *testing.T, api *plugintest.API, raw string) {
	api.On("LoadPluginConfiguration", mock.Anything).Run(func(args mock.Arguments) {
		require.NoError(t, json.Unmarshal([]byte(raw), args.Get(0)))
	}).Return(nil).Once()
}

// serveOldServer is a server with 2FA turned on, where the grace period of old accounts is over.
func serveOldServer(api *plugintest.API) {
	enabled := true
	api.On("GetConfig").Return(&model.Config{
		ServiceSettings: model.ServiceSettings{EnableMultifactorAuthentication: &enabled},
	})
	api.On("KVGet", "enforced_since").Return([]byte("0"), nil)
	api.On("KVGet", mock.Anything).Return(nil, nil).Maybe()
	api.On("GetUsers", mock.Anything).Return([]*model.User{maria}, nil)
	api.On("RegisterCommand", mock.Anything).Return(nil)
}

func start(t *testing.T, p *app.Plugin) {
	require.NoError(t, p.OnConfigurationChange())
	require.NoError(t, p.OnActivate())
	synctest.Wait()
}

func stop(t *testing.T, p *app.Plugin) {
	require.NoError(t, p.OnDeactivate())
}

func TestPlugin_RefusesLoginsWithout2FA(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, api := newPlugin(t)
		serveSettings(t, api, `{"mode": "enforce", "gracehours": 24, "allowedusernames": "@oleh"}`)
		serveOldServer(api)
		api.On("LogWarn", mock.Anything, "username", "anna").Return().Once()
		start(t, p)
		defer stop(t, p)

		assert.NotEmpty(t, p.UserWillLogIn(&plugin.Context{}, anna))
		assert.Empty(t, p.UserWillLogIn(&plugin.Context{}, oleh))
	})
}

func TestPlugin_AcceptsSettings(t *testing.T) {
	cases := []struct{ name, raw string }{
		{"number", `{"mode": "enforce", "gracehours": 24, "allowedusernames": ""}`},
		{"number typed as text", `{"mode": "enforce", "gracehours": "24", "allowedusernames": ""}`},
		{"nobody is allowed", `{"mode": "enforce", "gracehours": 0, "allowedusernames": null}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, api := newPlugin(t)
			serveSettings(t, api, tc.raw)

			assert.NoError(t, p.OnConfigurationChange())
		})
	}
}

func TestPlugin_RejectsSettings(t *testing.T) {
	cases := []struct{ name, raw string }{
		{"cannot be read", `null`},
		{"negative grace", `{"mode": "enforce", "gracehours": -1, "allowedusernames": ""}`},
		{"empty grace", `{"mode": "enforce", "gracehours": null, "allowedusernames": ""}`},
		{"unknown mode", `{"mode": "off", "gracehours": 24, "allowedusernames": ""}`},
		{"mode is not text", `{"mode": 1, "gracehours": 24, "allowedusernames": ""}`},
		{"names are not text", `{"mode": "enforce", "gracehours": 24, "allowedusernames": 5}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			p, api := newPlugin(t)
			serveSettings(t, api, tc.raw)

			assert.Error(t, p.OnConfigurationChange())
		})
	}
}

func TestPlugin_DoesNotStartWithoutSettings(t *testing.T) {
	p, api := newPlugin(t)
	serveSettings(t, api, `{"mode": "enforce", "gracehours": -1, "allowedusernames": ""}`)

	require.Error(t, p.OnConfigurationChange())
	assert.ErrorContains(t, p.OnActivate(), "settings")
}

func TestPlugin_KeepsTheLastGoodSettings(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, api := newPlugin(t)
		serveSettings(t, api, `{"mode": "enforce", "gracehours": 24, "allowedusernames": "oleh"}`)
		serveSettings(t, api, `{"mode": "enforce", "gracehours": -1, "allowedusernames": ""}`)
		serveOldServer(api)
		start(t, p)
		defer stop(t, p)

		require.Error(t, p.OnConfigurationChange())

		assert.Empty(t, p.UserWillLogIn(&plugin.Context{}, oleh))
	})
}

func TestPlugin_SweepsAfterASettingsChange(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, api := newPlugin(t)
		serveSettings(t, api, `{"mode": "enforce", "gracehours": 24, "allowedusernames": ""}`)
		serveSettings(t, api, `{"mode": "enforce", "gracehours": 1, "allowedusernames": ""}`)
		serveOldServer(api)
		start(t, p)

		require.NoError(t, p.OnConfigurationChange())
		synctest.Wait()

		stop(t, p)
		api.AssertNumberOfCalls(t, "GetUsers", 2)
	})
}

// synctest fails this test if the sweep goroutine outlives OnDeactivate.
func TestPlugin_StopsSweeping(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, api := newPlugin(t)
		serveSettings(t, api, `{"mode": "enforce", "gracehours": 24, "allowedusernames": ""}`)
		serveOldServer(api)
		start(t, p)

		stop(t, p)

		api.AssertNumberOfCalls(t, "GetUsers", 1)
	})
}

func TestPlugin_StopsAfterAFailedStart(t *testing.T) {
	p, _ := newPlugin(t)

	assert.NoError(t, p.OnDeactivate())
}

func TestPlugin_AllowsTheLoginAfterAPanic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, api := newPlugin(t)
		serveSettings(t, api, `{"mode": "enforce", "gracehours": 24, "allowedusernames": ""}`)
		serveOldServer(api)
		api.On("LogWarn", mock.Anything, "username", "anna").Panic("boom")
		api.On("LogError", mock.Anything, "hook", "UserWillLogIn", "error", mock.Anything).Return().Once()
		start(t, p)
		defer stop(t, p)

		assert.Empty(t, p.UserWillLogIn(&plugin.Context{}, anna))
	})
}

func TestPlugin_AnswersTheCommandPrivately(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, api := newPlugin(t)
		serveSettings(t, api, `{"mode": "enforce", "gracehours": 24, "allowedusernames": ""}`)
		serveOldServer(api)
		api.On("HasPermissionTo", "caller", model.PermissionManageSystem).Return(false)
		start(t, p)
		defer stop(t, p)

		response, appErr := p.ExecuteCommand(
			&plugin.Context{},
			&model.CommandArgs{UserId: "caller", Command: "/2fa"},
		)

		require.Nil(t, appErr)
		assert.Equal(t, &model.CommandResponse{
			ResponseType: model.CommandResponseTypeEphemeral,
			Text:         "Only system administrators can use this command.",
		}, response)
	})
}

func TestPlugin_RemindsByDefault(t *testing.T) {
	cases := []struct{ name, raw string }{
		{"no mode", `{"gracehours": 0, "allowedusernames": ""}`},
		{"empty mode", `{"mode": null, "gracehours": 0, "allowedusernames": ""}`},
		{"remind", `{"mode": "remind", "gracehours": 0, "allowedusernames": ""}`},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				p, api := newPlugin(t)
				serveSettings(t, api, tc.raw)
				api.On("GetConfig").Return(&model.Config{})
				api.On("LogError", mock.Anything, "error", mock.Anything).Return()
				api.On("KVDelete", "enforced_since").Return(nil).Once()
				api.On("RegisterCommand", mock.Anything).Return(nil)
				start(t, p)
				defer stop(t, p)

				assert.Empty(t, p.UserWillLogIn(&plugin.Context{}, anna))
			})
		})
	}
}

func TestPlugin_ClearsTheStartWhenItGoesBackToReminding(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		p, api := newPlugin(t)
		serveSettings(t, api, `{"mode": "enforce", "gracehours": 24, "allowedusernames": ""}`)
		serveSettings(t, api, `{"mode": "remind", "gracehours": 24, "allowedusernames": ""}`)
		serveOldServer(api)
		api.On("KVDelete", "enforced_since").Return(nil)
		start(t, p)
		defer stop(t, p)

		require.NoError(t, p.OnConfigurationChange())

		assert.Empty(t, p.UserWillLogIn(&plugin.Context{}, anna))
	})
}

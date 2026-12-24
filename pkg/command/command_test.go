package command_test

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"strings"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin/plugintest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/command"
	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/enforcer"
)

const callerID = "caller"

type fixture struct {
	api      *plugintest.API
	enforcer *MockEnforcer
	grants   *MockGrants
}

func newFixture(t *testing.T, admin bool) fixture {
	api := &plugintest.API{}
	api.On("HasPermissionTo", callerID, model.PermissionManageSystem).Return(admin)
	t.Cleanup(func() { api.AssertExpectations(t) })
	ctrl := gomock.NewController(t)

	return fixture{api: api, enforcer: NewMockEnforcer(ctrl), grants: NewMockGrants(ctrl)}
}

func newFixtureInMode(t *testing.T, enforces bool) fixture {
	f := newFixture(t, true)
	f.enforcer.EXPECT().Enforces().Return(enforces).AnyTimes()

	return f
}

func (f fixture) execute(text string) string {
	return command.NewHandler(f.enforcer, f.grants, f.api).Execute(context.Background(), callerID, text)
}

func TestExecute_NeedsSystemAdmin(t *testing.T) {
	for _, text := range []string{"/2fa", "/2fa help", "/2fa list", "/2fa grant @anna", "/2fa remind"} {
		t.Run(text, func(t *testing.T) {
			assert.Equal(
				t,
				"Only system administrators can use this command.",
				newFixture(t, false).execute(text),
			)
		})
	}
}

func TestExecute_Help(t *testing.T) {
	for _, text := range []string{"/2fa", "/2fa help", "/2fa dance"} {
		t.Run(text, func(t *testing.T) {
			assert.Contains(t, newFixture(t, true).execute(text), "/2fa grant @user...")
		})
	}
}

func TestExecute_List(t *testing.T) {
	t.Run("shows when each person is blocked", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			f := newFixtureInMode(t, true)
			f.enforcer.EXPECT().Without2FA(gomock.Any()).Return([]enforcer.Person{
				{Username: "anna", BlockedFrom: time.Now()},
				{Username: "ci-runner", Allowed: true},
				{Username: "maria", BlockedFrom: time.Now().Add(90 * time.Minute)},
			}, nil)

			assert.Equal(t, "People without 2FA: 3\n"+
				"* `@anna`: blocked\n"+
				"* `@ci-runner`: on the allowed list\n"+
				"* `@maria`: blocked in 2 h", f.execute("/2fa list"))
		})
	})

	t.Run("nobody", func(t *testing.T) {
		f := newFixtureInMode(t, true)
		f.enforcer.EXPECT().Without2FA(gomock.Any()).Return(nil, nil)

		assert.Equal(t, "Everyone who can use 2FA has it.", f.execute("/2fa list"))
	})

	t.Run("cuts a long list", func(t *testing.T) {
		people := make([]enforcer.Person, 150)
		for i := range people {
			people[i] = enforcer.Person{Username: fmt.Sprintf("user%d", i)}
		}
		f := newFixtureInMode(t, true)
		f.enforcer.EXPECT().Without2FA(gomock.Any()).Return(people, nil)

		got := f.execute("/2fa list")

		assert.Equal(t, 100, strings.Count(got, "`@user"))
		assert.Contains(t, got, "and 50 more")
	})
}

func TestExecute_ListFails(t *testing.T) {
	t.Run("2fa is turned off on the server", func(t *testing.T) {
		f := newFixtureInMode(t, true)
		f.enforcer.EXPECT().Without2FA(gomock.Any()).Return(nil, enforcer.Err2FAOff)

		assert.Contains(t, f.execute("/2fa list"), "turned off on this server")
	})

	t.Run("other error", func(t *testing.T) {
		f := newFixtureInMode(t, true)
		f.enforcer.EXPECT().Without2FA(gomock.Any()).Return(nil, errors.New("database is down"))
		f.api.On("LogError", mock.Anything, "error", "database is down").Return()

		assert.Contains(t, f.execute("/2fa list"), "Something went wrong")
	})
}

func TestExecute_Grant(t *testing.T) {
	f := newFixtureInMode(t, true)
	f.api.On("GetUsersByUsernames", []string{"anna", "maria"}).Return([]*model.User{
		{Id: "id-maria", Username: "maria", MfaActive: true},
		{Id: "id-anna", Username: "anna"},
	}, nil)
	f.grants.EXPECT().Give("id-anna").Return(nil)
	f.api.On("LogInfo", mock.Anything, "username", "anna", "granted_by", callerID).Return()

	got := f.execute("/2fa grant @Anna, @maria")

	assert.Equal(t, "`@anna` can log in for the next 24 hours to set up 2FA.\n"+
		"`@maria` already has 2FA or cannot use it. Nothing was changed.", got)
}

func TestExecute_GrantRejected(t *testing.T) {
	t.Run("no users", func(t *testing.T) {
		assert.Contains(t, newFixtureInMode(t, true).execute("/2fa grant"), "Usage: `/2fa grant @user...`")
	})

	t.Run("unknown user", func(t *testing.T) {
		f := newFixtureInMode(t, true)
		f.api.On("GetUsersByUsernames", []string{"anna", "nobody"}).
			Return([]*model.User{{Id: "id-anna", Username: "anna"}}, nil)

		assert.Contains(t, f.execute("/2fa grant @anna @nobody"), "No such user: `@nobody`")
	})
}

func TestExecute_GrantFails(t *testing.T) {
	t.Run("users cannot be read", func(t *testing.T) {
		f := newFixtureInMode(t, true)
		f.api.On("GetUsersByUsernames", []string{"anna"}).
			Return(nil, model.NewAppError("test", "test.error", nil, "", http.StatusInternalServerError))
		f.api.On("LogError", mock.Anything, "error", mock.Anything).Return()

		assert.Contains(t, f.execute("/2fa grant @anna"), "Something went wrong")
	})

	t.Run("grant cannot be saved", func(t *testing.T) {
		f := newFixtureInMode(t, true)
		f.api.On("GetUsersByUsernames", []string{"anna"}).
			Return([]*model.User{{Id: "id-anna", Username: "anna"}}, nil)
		f.grants.EXPECT().Give("id-anna").Return(errors.New("database is down"))
		f.api.On("LogError", mock.Anything, "error", mock.Anything).Return()

		assert.Contains(t, f.execute("/2fa grant @anna"), "Something went wrong")
	})
}

func TestDefinition(t *testing.T) {
	definition := command.Definition()

	require.NoError(t, definition.AutocompleteData.IsValid())
	assert.Equal(t, "2fa", definition.Trigger)
	assert.True(t, definition.AutoComplete)
	assert.Equal(t, model.SystemAdminRoleId, definition.AutocompleteData.RoleID)
}

func TestExecute_RemindMode(t *testing.T) {
	t.Run("list", func(t *testing.T) {
		f := newFixtureInMode(t, false)
		f.enforcer.EXPECT().Without2FA(gomock.Any()).Return([]enforcer.Person{
			{Username: "anna"}, {Username: "ci-runner", Allowed: true},
		}, nil)

		assert.Equal(t, "Remind mode is on, so nobody is blocked.\n\nPeople without 2FA: 2\n"+
			"* `@anna`\n"+
			"* `@ci-runner`: on the allowed list", f.execute("/2fa list"))
	})

	t.Run("grant changes nothing", func(t *testing.T) {
		assert.Equal(t, "Remind mode is on, so nobody is blocked. Nothing was changed.",
			newFixtureInMode(t, false).execute("/2fa grant @anna"))
	})
}

func TestExecute_RemindEveryone(t *testing.T) {
	cases := []struct {
		name   string
		report enforcer.Report
		want   string
	}{
		{"nobody needs it", enforcer.Report{}, "Nobody needs a reminder."},
		{"one", enforcer.Report{Sent: 1}, "Messages sent: 1"},
		{"groups people by reason", enforcer.Report{Sent: 12, Skipped: []enforcer.Skip{
			{Username: "anna", Reason: enforcer.ReasonBlocked},
			{Username: "maria", Reason: enforcer.ReasonFailed},
			{Username: "oleh", Reason: enforcer.ReasonBlocked},
		}}, "Messages sent: 12\n\nNot sent:\n" +
			"* already blocked, so they cannot read it: `@anna` `@oleh`\n" +
			"* failed, the details are in the server log: `@maria`"},
		{"time ran out", enforcer.Report{Sent: 500, Unreached: 7}, "Messages sent: 500\n\n" +
			"**Time ran out, 7 more people were not checked.** Run the same command again now. " +
			"It skips people who got a message in the last 5 minutes."},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, true)
			f.api.On("LogInfo", mock.Anything, "sent", mock.Anything, "requested_by", callerID).Return()
			f.enforcer.EXPECT().RemindEveryone(gomock.Any()).Return(tc.report, nil)

			assert.Equal(t, tc.want, f.execute("/2fa remind"))
		})
	}
}

func TestExecute_RemindCutsALongList(t *testing.T) {
	skipped := make([]enforcer.Skip, 150)
	for i := range skipped {
		skipped[i] = enforcer.Skip{Username: fmt.Sprintf("user%d", i), Reason: enforcer.ReasonBlocked}
	}
	f := newFixture(t, true)
	f.api.On("LogInfo", mock.Anything, "sent", mock.Anything, "requested_by", callerID).Return()
	f.enforcer.EXPECT().RemindEveryone(gomock.Any()).Return(enforcer.Report{Skipped: skipped}, nil)

	got := f.execute("/2fa remind")

	assert.Equal(t, 100, strings.Count(got, "`@user"))
	assert.Contains(t, got, "and 50 more")
}

func TestExecute_RemindUsers(t *testing.T) {
	anna := &model.User{Id: "id-anna", Username: "anna"}
	oleh := &model.User{Id: "id-oleh", Username: "oleh"}
	f := newFixture(t, true)
	f.api.On("LogInfo", mock.Anything, "sent", mock.Anything, "requested_by", callerID).Return()
	f.api.On("GetUsersByUsernames", []string{"oleh", "anna"}).Return([]*model.User{anna, oleh}, nil)
	f.enforcer.EXPECT().
		RemindUsers(gomock.Any(), []*model.User{oleh, anna}).
		Return(enforcer.Report{Sent: 2}, nil)

	assert.Equal(t, "Messages sent: 2", f.execute("/2fa remind @Oleh, @anna @oleh"))
}

func TestExecute_RemindSendsNothing(t *testing.T) {
	t.Run("unknown user", func(t *testing.T) {
		f := newFixture(t, true)
		f.api.On("GetUsersByUsernames", []string{"anna", "nobody"}).
			Return([]*model.User{{Id: "id-anna", Username: "anna"}}, nil)

		assert.Equal(
			t,
			"No such user: `@nobody`. Nothing was changed or sent.",
			f.execute("/2fa remind @anna @nobody"),
		)
	})

	t.Run("2fa is turned off on the server", func(t *testing.T) {
		f := newFixture(t, true)
		f.enforcer.EXPECT().RemindEveryone(gomock.Any()).Return(enforcer.Report{}, enforcer.Err2FAOff)

		assert.Contains(t, f.execute("/2fa remind"), "turned off on this server")
	})

	t.Run("other error", func(t *testing.T) {
		f := newFixture(t, true)
		f.enforcer.EXPECT().
			RemindEveryone(gomock.Any()).
			Return(enforcer.Report{}, errors.New("database is down"))
		f.api.On("LogError", mock.Anything, "error", "database is down").Return()

		assert.Contains(t, f.execute("/2fa remind"), "Something went wrong")
	})
}

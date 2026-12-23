package enforcer_test

import (
	"bytes"
	"context"
	"encoding/gob"
	"errors"
	"net/http"
	"strconv"
	"sync/atomic"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin/plugintest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"

	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/enforcer"
	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/grants"
	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/policy"
	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/sessions"
)

const startKey = "enforced_since"

var (
	anna  = &model.User{Id: "id-anna", Username: "anna"}
	oleh  = &model.User{Id: "id-oleh", Username: "oleh"}
	maria = &model.User{Id: "id-maria", Username: "maria", MfaActive: true}
)

// config arrives through gob, like in a real plugin. Gob drops zero values: a pointer to false becomes nil.
func config(t *testing.T, mfa bool) *model.Config {
	sent := model.Config{ServiceSettings: model.ServiceSettings{EnableMultifactorAuthentication: &mfa}}

	var wire bytes.Buffer
	require.NoError(t, gob.NewEncoder(&wire).Encode(sent))

	received := &model.Config{}
	require.NoError(t, gob.NewDecoder(&wire).Decode(received))

	return received
}

func appError() *model.AppError {
	return model.NewAppError("test", "test.error", nil, "", http.StatusInternalServerError)
}

func newAPI(t *testing.T) *plugintest.API {
	api := &plugintest.API{}
	t.Cleanup(func() { api.AssertExpectations(t) })

	return api
}

// newEnforcingAPI is a server with 2FA turned on, where the grace period of old accounts is over.
func newEnforcingAPI(t *testing.T) *plugintest.API {
	api := newAPI(t)
	api.On("GetConfig").Return(config(t, true))
	api.On("KVGet", startKey).Return([]byte("0"), nil)

	return api
}

func noGrant(api *plugintest.API, userID string) {
	api.On("KVGet", "grant_"+userID).Return(nil, nil)
}

func newEnforcer(api *plugintest.API, store enforcer.Sessions) *enforcer.Enforcer {
	return enforcer.New(api, store, grants.NewStore(api), func() policy.Settings {
		return policy.Settings{Grace: 24 * time.Hour, Allowed: map[string]bool{"ci-runner": true}}
	})
}

func page(number int) *model.UserGetOptions {
	return &model.UserGetOptions{Active: true, Page: number, PerPage: 200}
}

// sweepOnce runs the enforcer until its first sweep is over.
func sweepOnce(t *testing.T, e *enforcer.Enforcer) {
	ctx, cancel := context.WithCancel(t.Context())
	go e.Run(ctx)
	synctest.Wait()
	cancel()
	synctest.Wait()
}

func TestCheckLogin_Refuses(t *testing.T) {
	api := newEnforcingAPI(t)
	noGrant(api, "id-anna")
	api.On("LogWarn", mock.Anything, "username", "anna").Return().Once()

	reason := newEnforcer(api, NewMockSessions(gomock.NewController(t))).CheckLogin(anna)

	assert.Contains(t, reason, "Two-factor authentication")
}

func TestCheckLogin_Allows(t *testing.T) {
	api := newEnforcingAPI(t)

	assert.Empty(t, newEnforcer(api, NewMockSessions(gomock.NewController(t))).CheckLogin(maria))
}

func TestCheckLogin_AllowsAndLogsWhenItCannotDecide(t *testing.T) {
	cases := []struct {
		name  string
		setup func(api *plugintest.API)
	}{
		{"2fa is turned off on the server", func(api *plugintest.API) {
			api.On("GetConfig").Return(config(t, false))
		}},
		{"no server settings", func(api *plugintest.API) {
			api.On("GetConfig").Return(nil)
		}},
		{"start date cannot be read", func(api *plugintest.API) {
			api.On("GetConfig").Return(config(t, true))
			api.On("KVGet", startKey).Return(nil, appError())
		}},
		{"start date is damaged", func(api *plugintest.API) {
			api.On("GetConfig").Return(config(t, true))
			api.On("KVGet", startKey).Return([]byte("soon"), nil)
		}},
		{"start date cannot be saved", func(api *plugintest.API) {
			api.On("GetConfig").Return(config(t, true))
			api.On("KVGet", startKey).Return(nil, nil)
			api.On("KVCompareAndSet", startKey, []byte(nil), mock.Anything).Return(false, appError())
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			api := newAPI(t)
			tc.setup(api)
			api.On("LogError", mock.Anything, "error", mock.Anything).Return().Once()

			assert.Empty(t, newEnforcer(api, NewMockSessions(gomock.NewController(t))).CheckLogin(anna))
		})
	}
}

func TestCheckLogin_GraceStartsWithTheFirstDecision(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := []byte(strconv.FormatInt(time.Now().UnixMilli(), 10))
		api := newAPI(t)
		api.On("GetConfig").Return(config(t, true))
		api.On("KVGet", startKey).Return(nil, nil).Once()
		api.On("KVCompareAndSet", startKey, []byte(nil), now).Return(true, nil).Once()
		noGrant(api, "id-anna")
		api.On("LogWarn", mock.Anything, "username", "anna").Return().Once()
		e := newEnforcer(api, NewMockSessions(gomock.NewController(t)))

		first := e.CheckLogin(anna)
		time.Sleep(24 * time.Hour)
		second := e.CheckLogin(anna)

		assert.Empty(t, first)
		assert.NotEmpty(t, second)
	})
}

func TestCheckLogin_UsesTheStartSavedByAnotherNode(t *testing.T) {
	api := newAPI(t)
	api.On("GetConfig").Return(config(t, true))
	api.On("KVGet", startKey).Return(nil, nil).Once()
	api.On("KVCompareAndSet", startKey, []byte(nil), mock.Anything).Return(false, nil)
	api.On("KVGet", startKey).Return([]byte("0"), nil).Once()
	noGrant(api, "id-anna")
	api.On("LogWarn", mock.Anything, "username", "anna").Return()

	assert.NotEmpty(t, newEnforcer(api, NewMockSessions(gomock.NewController(t))).CheckLogin(anna))
}

func TestRun_LogsOutBlockedUsers(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := newEnforcingAPI(t)
		api.On("GetUsers", page(0)).Return([]*model.User{anna, maria, oleh}, nil).Once()
		noGrant(api, "id-anna")
		api.On("RevokeSession", "s1").Return(nil).Once()
		api.On("RevokeSession", "s2").Return(nil).Once()
		api.On("LogWarn", mock.Anything, "username", "anna", "sessions", 2).Return().Once()
		store := NewMockSessions(gomock.NewController(t))
		store.EXPECT().List(gomock.Any(), []string{"id-anna", "id-oleh"}).Return([]sessions.Session{
			{ID: "s1", UserID: "id-anna"}, {ID: "s2", UserID: "id-anna"},
		}, nil)

		sweepOnce(t, newEnforcer(api, store))
	})
}

func TestRun_ReadsEveryPage(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		full := make([]*model.User, 200)
		for i := range full {
			full[i] = maria
		}
		api := newEnforcingAPI(t)
		api.On("GetUsers", page(0)).Return(full, nil).Once()
		api.On("GetUsers", page(1)).Return([]*model.User{anna}, nil).Once()
		store := NewMockSessions(gomock.NewController(t))
		store.EXPECT().List(gomock.Any(), []string{"id-anna"}).Return(nil, nil)

		sweepOnce(t, newEnforcer(api, store))
	})
}

func TestRun_BlocksNobodyWhile2FAIsOff(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := newAPI(t)
		api.On("GetConfig").Return(config(t, false))
		api.On("LogError", mock.Anything, "error", mock.Anything).Return().Once()

		sweepOnce(t, newEnforcer(api, NewMockSessions(gomock.NewController(t))))
	})
}

func TestRun_GoesOnAfterAFailure(t *testing.T) {
	t.Run("revoke", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			api := newEnforcingAPI(t)
			api.On("GetUsers", page(0)).Return([]*model.User{anna, oleh}, nil)
			noGrant(api, "id-anna")
			noGrant(api, "id-oleh")
			api.On("RevokeSession", "s1").Return(appError()).Once()
			api.On("RevokeSession", "s2").Return(nil).Once()
			api.On("LogError", mock.Anything, "username", "anna", "error", mock.Anything).Return().Once()
			api.On("LogWarn", mock.Anything, "username", "oleh", "sessions", 1).Return().Once()
			store := NewMockSessions(gomock.NewController(t))
			store.EXPECT().List(gomock.Any(), gomock.Any()).Return([]sessions.Session{
				{ID: "s1", UserID: "id-anna"}, {ID: "s2", UserID: "id-oleh"},
			}, nil)

			sweepOnce(t, newEnforcer(api, store))
		})
	})

	t.Run("one page of users", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			api := newEnforcingAPI(t)
			api.On("GetUsers", page(0)).Return(nil, appError()).Once()
			api.On("GetUsers", page(1)).Return([]*model.User{anna}, nil).Once()
			api.On("LogError", mock.Anything, "error", mock.Anything).Return().Once()
			store := NewMockSessions(gomock.NewController(t))
			store.EXPECT().List(gomock.Any(), []string{"id-anna"}).Return(nil, nil)

			sweepOnce(t, newEnforcer(api, store))
		})
	})

	t.Run("sessions of one page", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			full := make([]*model.User, 200)
			for i := range full {
				full[i] = anna
			}
			api := newEnforcingAPI(t)
			api.On("GetUsers", page(0)).Return(full, nil).Once()
			api.On("GetUsers", page(1)).Return([]*model.User{oleh}, nil).Once()
			api.On("LogError", mock.Anything, "error", mock.Anything).Return().Once()
			store := NewMockSessions(gomock.NewController(t))
			store.EXPECT().List(gomock.Any(), gomock.Len(200)).Return(nil, errors.New("database is down"))
			store.EXPECT().List(gomock.Any(), []string{"id-oleh"}).Return(nil, nil)

			sweepOnce(t, newEnforcer(api, store))
		})
	})
}

func TestRun_GivesUpWhenUsersCannotBeRead(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := newEnforcingAPI(t)
		api.On("GetUsers", page(0)).Return(nil, appError()).Once()
		api.On("GetUsers", page(1)).Return(nil, appError()).Once()
		api.On("LogError", mock.Anything, "error", mock.Anything).Return().Twice()

		sweepOnce(t, newEnforcer(api, NewMockSessions(gomock.NewController(t))))
	})
}

func TestRun_SurvivesAPanic(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := newEnforcingAPI(t)
		api.On("GetUsers", page(0)).Panic("boom").Once()
		api.On("GetUsers", page(0)).Return([]*model.User{maria}, nil).Once()
		api.On("LogError", mock.Anything, "error", mock.Anything).Return().Once()
		e := newEnforcer(api, NewMockSessions(gomock.NewController(t)))
		ctx, cancel := context.WithCancel(t.Context())

		go e.Run(ctx)
		synctest.Wait()
		e.Wake()
		synctest.Wait()

		cancel()
		synctest.Wait()
		api.AssertNumberOfCalls(t, "GetUsers", 2)
	})
}

func TestRun_RepeatsEveryFiveMinutes(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := newEnforcingAPI(t)
		api.On("GetUsers", page(0)).Return([]*model.User{maria}, nil)
		ctx, cancel := context.WithCancel(t.Context())

		go newEnforcer(api, NewMockSessions(gomock.NewController(t))).Run(ctx)
		time.Sleep(11 * time.Minute)
		synctest.Wait()

		cancel()
		synctest.Wait()
		api.AssertNumberOfCalls(t, "GetUsers", 3)
	})
}

func TestRun_SweepsDoNotOverlap(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		var started atomic.Int32
		api := newEnforcingAPI(t)
		api.On("GetUsers", page(0)).Run(func(mock.Arguments) {
			started.Add(1)
			time.Sleep(time.Minute)
		}).
			Return([]*model.User{maria}, nil)
		e := newEnforcer(api, NewMockSessions(gomock.NewController(t)))
		ctx, cancel := context.WithCancel(t.Context())

		go e.Run(ctx)
		synctest.Wait()
		e.Wake()
		e.Wake()
		e.Wake()
		synctest.Wait()
		during := started.Load()
		time.Sleep(4 * time.Minute)
		synctest.Wait()

		cancel()
		synctest.Wait()
		assert.Equal(t, int32(1), during)
		assert.Equal(t, int32(2), started.Load())
	})
}

func TestRun_StopsInTheMiddleOfASweep(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		ctx, cancel := context.WithCancel(t.Context())
		api := newEnforcingAPI(t)
		api.On("GetUsers", page(0)).Return([]*model.User{anna}, nil)
		noGrant(api, "id-anna")
		api.On("RevokeSession", "s1").Run(func(mock.Arguments) { cancel() }).Return(nil).Once()
		api.On("LogWarn", mock.Anything, "username", "anna", "sessions", 1).Return().Once()
		store := NewMockSessions(gomock.NewController(t))
		store.EXPECT().List(gomock.Any(), gomock.Any()).Return([]sessions.Session{
			{ID: "s1", UserID: "id-anna"}, {ID: "s2", UserID: "id-anna"},
		}, nil)

		newEnforcer(api, store).Run(ctx)
	})
}

func granted(api *plugintest.API, userID string, until time.Time) {
	api.On("KVGet", "grant_"+userID).Return([]byte(strconv.FormatInt(until.UnixMilli(), 10)), nil)
}

func TestGrant_LetsABlockedUserIn(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := newEnforcingAPI(t)
		granted(api, "id-anna", time.Now().Add(24*time.Hour))
		api.On("LogWarn", mock.Anything, "username", "anna").Return().Once()
		e := newEnforcer(api, NewMockSessions(gomock.NewController(t)))

		during := e.CheckLogin(anna)
		time.Sleep(24 * time.Hour)
		after := e.CheckLogin(anna)

		assert.Empty(t, during)
		assert.NotEmpty(t, after)
	})
}

func TestGrant_KeepsSessions(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := newEnforcingAPI(t)
		api.On("GetUsers", page(0)).Return([]*model.User{anna}, nil)
		granted(api, "id-anna", time.Now().Add(time.Hour))
		store := NewMockSessions(gomock.NewController(t))
		store.EXPECT().
			List(gomock.Any(), gomock.Any()).
			Return([]sessions.Session{{ID: "s1", UserID: "id-anna"}}, nil)

		sweepOnce(t, newEnforcer(api, store))
	})
}

func TestGrant_UnreadableGrantBlocksNobody(t *testing.T) {
	t.Run("login", func(t *testing.T) {
		api := newEnforcingAPI(t)
		api.On("KVGet", "grant_id-anna").Return(nil, appError())
		api.On("LogError", mock.Anything, "username", "anna", "error", mock.Anything).Return().Once()

		assert.Empty(t, newEnforcer(api, NewMockSessions(gomock.NewController(t))).CheckLogin(anna))
	})

	t.Run("sweep", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			api := newEnforcingAPI(t)
			api.On("GetUsers", page(0)).Return([]*model.User{anna}, nil)
			api.On("KVGet", "grant_id-anna").Return(nil, appError())
			api.On("LogError", mock.Anything, "username", "anna", "error", mock.Anything).Return().Once()
			store := NewMockSessions(gomock.NewController(t))
			store.EXPECT().List(gomock.Any(), gomock.Any()).
				Return([]sessions.Session{{ID: "s1", UserID: "id-anna"}}, nil)

			sweepOnce(t, newEnforcer(api, store))
		})
	})
}

func TestWithout2FA(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		now := time.Now()
		recent := &model.User{Id: "id-ivan", Username: "ivan", CreateAt: now.UnixMilli()}
		runner := &model.User{Id: "id-ci", Username: "ci-runner"}
		bot := &model.User{Id: "id-bot", Username: "bot", IsBot: true}
		api := newEnforcingAPI(t)
		api.On("GetUsers", page(0)).Return([]*model.User{anna, bot, runner, recent, maria, oleh}, nil)
		noGrant(api, "id-anna")
		noGrant(api, "id-ivan")
		granted(api, "id-oleh", now.Add(time.Hour))

		got, err := newEnforcer(api, NewMockSessions(gomock.NewController(t))).Without2FA(t.Context())

		require.NoError(t, err)
		assert.Equal(t, []enforcer.Person{
			{Username: "anna", BlockedFrom: time.UnixMilli(0).Add(24 * time.Hour)},
			{Username: "ci-runner", Allowed: true},
			{Username: "ivan", BlockedFrom: time.UnixMilli(now.UnixMilli()).Add(24 * time.Hour)},
			{Username: "oleh", BlockedFrom: time.UnixMilli(now.Add(time.Hour).UnixMilli())},
		}, got)
	})
}

func TestWithout2FA_Fails(t *testing.T) {
	t.Run("2fa is turned off on the server", func(t *testing.T) {
		api := newAPI(t)
		api.On("GetConfig").Return(config(t, false))

		_, err := newEnforcer(api, NewMockSessions(gomock.NewController(t))).Without2FA(t.Context())

		assert.ErrorIs(t, err, enforcer.Err2FAOff)
	})

	t.Run("users cannot be read", func(t *testing.T) {
		api := newEnforcingAPI(t)
		api.On("GetUsers", page(0)).Return(nil, appError())

		_, err := newEnforcer(api, NewMockSessions(gomock.NewController(t))).Without2FA(t.Context())

		assert.Error(t, err)
	})
}

package reminders_test

import (
	"errors"
	"net/http"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin/plugintest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/reminders"
)

const (
	key         = "reminded_id-anna"
	deadlineKey = "reminded_deadline_id-anna"
)

var (
	anna     = &model.User{Id: "id-anna", Username: "anna"}
	never    time.Time
	onceADay = model.PluginKVSetOptions{Atomic: true, ExpireInSeconds: 86400}
)

func appError() *model.AppError {
	return model.NewAppError("test", "test.error", nil, "", http.StatusInternalServerError)
}

// newAPI is a server where the bot exists.
func newAPI(t *testing.T) *plugintest.API {
	api := &plugintest.API{}
	api.On("EnsureBotUser", mock.Anything).Return("id-bot", nil).Once()
	t.Cleanup(func() { api.AssertExpectations(t) })

	return api
}

// remind returns the text that anna gets.
func remind(t *testing.T, key string, deadline time.Time) string {
	var text string

	api := newAPI(t)
	api.On("KVGet", key).Return(nil, nil)
	api.On("KVSetWithOptions", key, mock.Anything, onceADay).Return(true, nil)
	api.On("GetDirectChannel", "id-bot", "id-anna").Return(&model.Channel{Id: "id-channel"}, nil)
	api.On("CreatePost", mock.Anything).Run(func(args mock.Arguments) {
		post := args.Get(0).(*model.Post)
		assert.Equal(t, "id-bot", post.UserId)
		assert.Equal(t, "id-channel", post.ChannelId)
		text = post.Message
	}).Return(&model.Post{}, nil).Once()

	require.NoError(t, reminders.New(api).Remind(anna, deadline))

	return text
}

func TestRemind_ExplainsTheSteps(t *testing.T) {
	text := remind(t, key, never)

	assert.Contains(t, text, "@anna")
	assert.Contains(t, text, "**Profile > Security**")
	assert.Contains(t, text, "**Add MFA to Account**")
	assert.Contains(t, text, "phone app")
}

func TestRemind_HasNoDeadlineWithoutOne(t *testing.T) {
	assert.NotContains(t, remind(t, key, never), "logged out")
}

func TestRemind_NamesTheDeadline(t *testing.T) {
	cases := []struct {
		name string
		left time.Duration
		want string
	}{
		{"whole hours", 24 * time.Hour, "in 24 hours"},
		{"rounds up", 90 * time.Minute, "in 2 hours"},
		{"last hour", 10 * time.Minute, "in 1 hour,"},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			synctest.Test(t, func(t *testing.T) {
				text := remind(t, deadlineKey, time.Now().Add(tc.left))

				assert.Contains(t, text, tc.want)
				assert.Contains(t, text, "administrator")
			})
		})
	}
}

func TestRemind_OnlyOnceADay(t *testing.T) {
	t.Run("already reminded", func(t *testing.T) {
		api := newAPI(t)
		api.On("KVGet", key).Return([]byte("1"), nil)

		assert.NoError(t, reminders.New(api).Remind(anna, never))
	})

	t.Run("another node is faster", func(t *testing.T) {
		api := newAPI(t)
		api.On("KVGet", key).Return(nil, nil)
		api.On("KVSetWithOptions", key, mock.Anything, onceADay).Return(false, nil)

		assert.NoError(t, reminders.New(api).Remind(anna, never))
	})
}

func TestRemind_KeepsTheBot(t *testing.T) {
	api := newAPI(t)
	api.On("KVGet", key).Return([]byte("1"), nil).Twice()
	r := reminders.New(api)

	require.NoError(t, r.Remind(anna, never))
	assert.NoError(t, r.Remind(anna, never))
}

// The plugin API mock fails the test on every call that is not listed, so nothing is sent or recorded.
func TestRemind_SendsNothingAfterAFailure(t *testing.T) {
	t.Run("no bot", func(t *testing.T) {
		api := &plugintest.API{}
		taken := errors.New("username is taken")
		api.On("EnsureBotUser", mock.Anything).Return("", taken)

		assert.ErrorIs(t, reminders.New(api).Remind(anna, never), taken)
	})

	t.Run("record cannot be read", func(t *testing.T) {
		api := newAPI(t)
		api.On("KVGet", key).Return(nil, appError())

		assert.Error(t, reminders.New(api).Remind(anna, never))
	})

	t.Run("record cannot be saved", func(t *testing.T) {
		api := newAPI(t)
		api.On("KVGet", key).Return(nil, nil)
		api.On("KVSetWithOptions", key, mock.Anything, onceADay).Return(false, appError())

		assert.Error(t, reminders.New(api).Remind(anna, never))
	})

	t.Run("no channel", func(t *testing.T) {
		api := newAPI(t)
		api.On("KVGet", key).Return(nil, nil)
		api.On("KVSetWithOptions", key, mock.Anything, onceADay).Return(true, nil)
		api.On("GetDirectChannel", "id-bot", "id-anna").Return(nil, appError())

		assert.Error(t, reminders.New(api).Remind(anna, never))
	})
}

func TestRemind_ReportsAFailedPost(t *testing.T) {
	api := newAPI(t)
	api.On("KVGet", key).Return(nil, nil)
	api.On("KVSetWithOptions", key, mock.Anything, onceADay).Return(true, nil)
	api.On("GetDirectChannel", "id-bot", "id-anna").Return(&model.Channel{Id: "id-channel"}, nil)
	api.On("CreatePost", mock.Anything).Return(nil, appError())

	assert.Error(t, reminders.New(api).Remind(anna, never))
}

func TestRemind_PlainReminderDoesNotHoldBackTheDeadline(t *testing.T) {
	synctest.Test(t, func(t *testing.T) {
		api := newAPI(t)
		api.On("KVGet", key).Return([]byte("1"), nil).Once()
		api.On("KVGet", deadlineKey).Return(nil, nil).Once()
		api.On("KVSetWithOptions", deadlineKey, mock.Anything, onceADay).Return(true, nil).Once()
		api.On("KVGet", deadlineKey).Return([]byte("1"), nil).Once()
		api.On("GetDirectChannel", "id-bot", "id-anna").Return(&model.Channel{Id: "id-channel"}, nil).Once()
		api.On("CreatePost", mock.Anything).Return(&model.Post{}, nil).Once()
		r := reminders.New(api)
		deadline := time.Now().Add(24 * time.Hour)

		require.NoError(t, r.Remind(anna, never))
		require.NoError(t, r.Remind(anna, deadline))
		assert.NoError(t, r.Remind(anna, deadline))
	})
}

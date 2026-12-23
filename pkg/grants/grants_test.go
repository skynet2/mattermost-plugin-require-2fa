package grants_test

import (
	"net/http"
	"strconv"
	"testing"
	"testing/synctest"
	"time"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/mattermost/mattermost/server/public/plugin/plugintest"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/mock"
	"github.com/stretchr/testify/require"

	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/grants"
)

const key = "grant_id-anna"

func newAPI(t *testing.T) *plugintest.API {
	api := &plugintest.API{}
	t.Cleanup(func() { api.AssertExpectations(t) })

	return api
}

func appError() *model.AppError {
	return model.NewAppError("test", "test.error", nil, "", http.StatusInternalServerError)
}

func TestGive(t *testing.T) {
	t.Run("lasts a day and cleans up after itself", func(t *testing.T) {
		synctest.Test(t, func(t *testing.T) {
			tomorrow := []byte(strconv.FormatInt(time.Now().Add(24*time.Hour).UnixMilli(), 10))
			api := newAPI(t)
			api.On("KVSetWithOptions", key, tomorrow, model.PluginKVSetOptions{ExpireInSeconds: 86400}).
				Return(true, nil)

			assert.NoError(t, grants.NewStore(api).Give("id-anna"))
		})
	})

	t.Run("database error", func(t *testing.T) {
		api := newAPI(t)
		api.On("KVSetWithOptions", key, mock.Anything, mock.Anything).Return(false, appError())

		assert.Error(t, grants.NewStore(api).Give("id-anna"))
	})
}

func TestUntil(t *testing.T) {
	t.Run("granted", func(t *testing.T) {
		api := newAPI(t)
		api.On("KVGet", key).Return([]byte("1767225600000"), nil)

		until, err := grants.NewStore(api).Until("id-anna")

		require.NoError(t, err)
		assert.Equal(t, int64(1767225600000), until.UnixMilli())
	})

	t.Run("not granted", func(t *testing.T) {
		api := newAPI(t)
		api.On("KVGet", key).Return(nil, nil)

		until, err := grants.NewStore(api).Until("id-anna")

		require.NoError(t, err)
		assert.True(t, until.IsZero())
	})
}

func TestUntil_Fails(t *testing.T) {
	t.Run("database error", func(t *testing.T) {
		api := newAPI(t)
		api.On("KVGet", key).Return(nil, appError())

		_, err := grants.NewStore(api).Until("id-anna")

		assert.Error(t, err)
	})

	t.Run("damaged value", func(t *testing.T) {
		api := newAPI(t)
		api.On("KVGet", key).Return([]byte("soon"), nil)

		_, err := grants.NewStore(api).Until("id-anna")

		assert.Error(t, err)
	})
}

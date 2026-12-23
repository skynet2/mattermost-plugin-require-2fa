//go:build postgres

package sessions_test

import (
	"context"
	"database/sql"
	"errors"
	"os"
	"testing"

	_ "github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/sessions"
)

type database struct {
	db  *sql.DB
	err error
}

func (d database) GetMasterDB() (*sql.DB, error) {
	return d.db, d.err
}

// newDatabase has a sessions table like the server's, visible only to this test.
func newDatabase(t *testing.T) database {
	db, err := sql.Open("postgres", os.Getenv("TEST_DATABASE_URL"))
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, db.Close()) })
	db.SetMaxOpenConns(1)

	_, err = db.Exec(`CREATE TEMP TABLE sessions (
		id varchar(26) PRIMARY KEY, userid varchar(26), isoauth boolean, props jsonb)`)
	require.NoError(t, err)

	_, err = db.Exec(`INSERT INTO sessions VALUES
		('web',    'anna',  false, '{"browser": "Firefox/140"}'),
		('mobile', 'anna',  false, '{"isMobile": "true"}'),
		('bare',   'anna',  NULL,  NULL),
		('token',  'anna',  false, '{"type": "UserAccessToken"}'),
		('app',    'anna',  true,  '{}'),
		('second', 'oleh',  false, '{}'),
		('other',  'maria', false, '{}')`)
	require.NoError(t, err)

	return database{db: db}
}

func TestStore_List(t *testing.T) {
	got, err := sessions.NewStore(newDatabase(t)).List(context.Background(), []string{"anna", "oleh"})

	require.NoError(t, err)
	assert.ElementsMatch(t, []sessions.Session{
		{ID: "web", UserID: "anna"},
		{ID: "mobile", UserID: "anna"},
		{ID: "bare", UserID: "anna"},
		{ID: "second", UserID: "oleh"},
	}, got)
}

func TestStore_ListFails(t *testing.T) {
	t.Run("no connection", func(t *testing.T) {
		down := errors.New("database is down")

		_, err := sessions.NewStore(database{err: down}).List(context.Background(), []string{"anna"})

		assert.ErrorIs(t, err, down)
	})

	t.Run("cancelled", func(t *testing.T) {
		ctx, cancel := context.WithCancel(context.Background())
		cancel()

		_, err := sessions.NewStore(newDatabase(t)).List(ctx, []string{"anna"})

		assert.ErrorIs(t, err, context.Canceled)
	})
}

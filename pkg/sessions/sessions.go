// Package sessions finds the sessions that people opened by logging in.
package sessions

import (
	"context"
	"database/sql"
	"errors"
	"fmt"
	"strings"

	"github.com/mattermost/mattermost/server/public/model"
)

// Sessions of personal access tokens and of OAuth apps are left out: nobody logged in to open them.
const query = `
SELECT id, userid
FROM sessions
WHERE userid = ANY(string_to_array($1, ','))
  AND isoauth IS NOT TRUE
  AND props->>'` + model.SessionPropType + `' IS DISTINCT FROM '` + model.SessionTypeUserAccessToken + `'`

type Session struct {
	ID     string
	UserID string
}

type Database interface {
	GetMasterDB() (*sql.DB, error)
}

type Store struct {
	database Database
}

func NewStore(database Database) *Store {
	return &Store{database: database}
}

// List returns the login sessions of the given users. It only reads: the plugin API ends sessions, but it
// has no way to list them.
func (s *Store) List(ctx context.Context, userIDs []string) ([]Session, error) {
	db, err := s.database.GetMasterDB()
	if err != nil {
		return nil, fmt.Errorf("connect to the database: %w", err)
	}

	rows, err := db.QueryContext(ctx, query, strings.Join(userIDs, ","))
	if err != nil {
		return nil, fmt.Errorf("query sessions: %w", err)
	}

	found, err := scan(rows)
	if err := errors.Join(err, rows.Close()); err != nil {
		return nil, fmt.Errorf("read sessions: %w", err)
	}

	return found, nil
}

func scan(rows *sql.Rows) ([]Session, error) {
	var found []Session

	for rows.Next() {
		var session Session
		if err := rows.Scan(&session.ID, &session.UserID); err != nil {
			return nil, err
		}

		found = append(found, session)
	}

	return found, rows.Err()
}

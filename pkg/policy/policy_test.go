package policy_test

import (
	"testing"
	"time"

	"github.com/mattermost/mattermost/server/public/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"

	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/policy"
)

var (
	start = time.Date(2026, 3, 1, 12, 0, 0, 0, time.UTC)
	later = start.Add(1000 * time.Hour)
)

func account(change func(*model.User)) *model.User {
	user := &model.User{Id: "id-anna", Username: "anna", CreateAt: start.Add(-1000 * time.Hour).UnixMilli()}
	change(user)

	return user
}

func unchanged(*model.User) {}

func TestBlocks_Blocked(t *testing.T) {
	cases := []struct {
		name string
		user *model.User
	}{
		{"password login", account(unchanged)},
		{"email login", account(func(u *model.User) { u.AuthService = model.UserAuthServiceEmail })},
		{"ldap login", account(func(u *model.User) { u.AuthService = model.UserAuthServiceLdap })},
		{"system admin", account(func(u *model.User) { u.Roles = model.SystemAdminRoleId })},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.True(
				t,
				policy.Settings{Enforce: true, Grace: 24 * time.Hour}.Blocks(tc.user, start, later),
			)
		})
	}
}

func TestBlocks_NotBlocked(t *testing.T) {
	cases := []struct {
		name string
		user *model.User
	}{
		{"has 2fa", account(func(u *model.User) { u.MfaActive = true })},
		{"bot", account(func(u *model.User) { u.IsBot = true })},
		{"allowed", account(func(u *model.User) { u.Username = "ci-runner" })},
		{"allowed in other case", account(func(u *model.User) { u.Username = "CI-Runner" })},
		{"gitlab login", account(func(u *model.User) { u.AuthService = "gitlab" })},
		{"saml login", account(func(u *model.User) { u.AuthService = model.UserAuthServiceSaml })},
	}
	settings := policy.Settings{Enforce: true, Allowed: map[string]bool{"ci-runner": true}}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.False(t, settings.Blocks(tc.user, start, later))
		})
	}
}

func TestBlocks_Grace(t *testing.T) {
	const day = 24 * time.Hour

	created := start.Add(100 * time.Hour)
	recent := account(func(u *model.User) { u.CreateAt = created.UnixMilli() })
	old := account(unchanged)

	cases := []struct {
		name  string
		user  *model.User
		grace time.Duration
		now   time.Time
		want  bool
	}{
		{"old account just before the end", old, day, start.Add(day - time.Millisecond), false},
		{"old account at the end", old, day, start.Add(day), true},
		{"new account just before the end", recent, day, created.Add(day - time.Millisecond), false},
		{"new account at the end", recent, day, created.Add(day), true},
		{"no grace, old account", old, 0, start, true},
		{"no grace, new account", recent, 0, created, true},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			assert.Equal(
				t,
				tc.want,
				policy.Settings{Enforce: true, Grace: tc.grace}.Blocks(tc.user, start, tc.now),
			)
		})
	}
}

func TestParse_Valid(t *testing.T) {
	cases := []struct {
		name    string
		grace   string
		allowed string
		want    policy.Settings
	}{
		{"defaults", "24", "", policy.Settings{Grace: 24 * time.Hour, Allowed: map[string]bool{}}},
		{"no grace", "0", "", policy.Settings{Allowed: map[string]bool{}}},
		{"commas", "0", "anna,oleh", policy.Settings{Allowed: map[string]bool{"anna": true, "oleh": true}}},
		{"spaces", "0", " anna  oleh\nivan ", policy.Settings{
			Allowed: map[string]bool{"anna": true, "oleh": true, "ivan": true},
		}},
		{"at signs and capitals", "0", "@Anna, @OLEH,", policy.Settings{
			Allowed: map[string]bool{"anna": true, "oleh": true},
		}},
	}

	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := policy.Parse("remind", tc.grace, tc.allowed)

			require.NoError(t, err)
			assert.Equal(t, tc.want, got)
		})
	}
}

func TestParse_Invalid(t *testing.T) {
	for _, grace := range []string{"-1", "", "soon", "1.5", "99999999999", "87601"} {
		t.Run(grace, func(t *testing.T) {
			_, err := policy.Parse("enforce", grace, "")

			assert.ErrorContains(t, err, "GraceHours")
		})
	}
}

func TestParse_Mode(t *testing.T) {
	for mode, enforce := range map[string]bool{"remind": false, "enforce": true} {
		t.Run(mode, func(t *testing.T) {
			got, err := policy.Parse(mode, "24", "")

			require.NoError(t, err)
			assert.Equal(t, enforce, got.Enforce)
		})
	}
}

func TestParse_InvalidMode(t *testing.T) {
	for _, mode := range []string{"", "Enforce", "off"} {
		t.Run(mode, func(t *testing.T) {
			_, err := policy.Parse(mode, "24", "")

			assert.ErrorContains(t, err, "Mode")
		})
	}
}

func TestBlocks_NobodyInRemindMode(t *testing.T) {
	assert.False(t, policy.Settings{}.Blocks(account(unchanged), start, later))
}

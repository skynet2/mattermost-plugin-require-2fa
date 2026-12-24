// Package reminders asks people in a private message to turn on two-factor authentication.
package reminders

import (
	"fmt"
	"math"
	"strconv"
	"sync"
	"time"

	"github.com/mattermost/mattermost/server/public/model"
)

const (
	pause = 24 * time.Hour

	// justNow is the shorter pause of RemindNow. It prevents a second message when the scheduled reminders run
	// at the same time, and lets an administrator repeat a command that ran out of time.
	justNow = 5 * time.Minute

	// Two keys, so that a plain reminder does not hold back the first message with a deadline. The server
	// allows 50 characters, and a user ID has 26.
	plainPrefix    = "reminded_"
	deadlinePrefix = "reminded_deadline_"

	// The names are those of the web and desktop apps in English.
	steps = "How to turn it on:\n" +
		"1. Open Mattermost in a browser or in the desktop app. The phone app cannot do this.\n" +
		"2. Click your profile picture and choose **Profile > Security**.\n" +
		"3. Next to **Multi-factor Authentication** click **Edit**, then **Add MFA to Account**.\n" +
		"4. Scan the QR code with an authenticator app, enter the code it shows and click **Save**."
)

// Server is the part of the plugin API that reminders need.
type Server interface {
	EnsureBotUser(bot *model.Bot) (string, error)
	GetDirectChannel(userID1, userID2 string) (*model.Channel, *model.AppError)
	CreatePost(post *model.Post) (*model.Post, *model.AppError)
	KVGet(key string) ([]byte, *model.AppError)
	KVSetWithOptions(key string, value []byte, options model.PluginKVSetOptions) (bool, *model.AppError)
}

type Reminders struct {
	server Server

	mutex sync.Mutex
	botID string // guarded by mutex
}

func New(server Server) *Reminders {
	return &Reminders{server: server}
}

// Remind sends the user a message, unless they got one of the same kind in the last 24 hours: with a
// deadline or without. The deadline is the zero time if there is none.
func (r *Reminders) Remind(user *model.User, deadline time.Time) error {
	_, err := r.send(user, deadline, pause)

	return err
}

// RemindNow is like Remind, but waits only 5 minutes instead of 24 hours. It returns false if nothing was
// sent because of that.
func (r *Reminders) RemindNow(user *model.User, deadline time.Time) (bool, error) {
	return r.send(user, deadline, justNow)
}

func (r *Reminders) send(user *model.User, deadline time.Time, wait time.Duration) (bool, error) {
	botID, err := r.ensureBot()
	if err != nil {
		return false, err
	}

	prefix := plainPrefix
	if !deadline.IsZero() {
		prefix = deadlinePrefix
	}

	// Recorded before sending: after a crash or a failure a missing message is better than a repeated one.
	recorded, err := r.record(prefix+user.Id, wait)
	if err != nil || !recorded {
		return false, err
	}

	channel, appErr := r.server.GetDirectChannel(botID, user.Id)
	if appErr != nil {
		return false, fmt.Errorf("open a direct channel: %w", appErr)
	}

	_, appErr = r.server.CreatePost(&model.Post{
		UserId:    botID,
		ChannelId: channel.Id,
		Message:   text(user.Username, deadline),
	})
	if appErr != nil {
		return false, fmt.Errorf("send a reminder: %w", appErr)
	}

	return true, nil
}

func (r *Reminders) ensureBot() (string, error) {
	r.mutex.Lock()
	defer r.mutex.Unlock()

	if r.botID != "" {
		return r.botID, nil
	}

	botID, err := r.server.EnsureBotUser(&model.Bot{
		Username:    "require-2fa",
		DisplayName: "2FA reminder",
		Description: "Reminds people to turn on two-factor authentication.",
	})
	if err != nil {
		return "", fmt.Errorf("create the bot @require-2fa: %w", err)
	}

	r.botID = botID

	return botID, nil
}

// record saves the current time under key. It returns false if the last record is younger than wait, or
// if someone else saves one at the same moment.
func (r *Reminders) record(key string, wait time.Duration) (bool, error) {
	// The atomic write below is enough for a first record, but it makes PostgreSQL log an error each time the
	// key exists.
	last, appErr := r.server.KVGet(key)
	if appErr != nil {
		return false, fmt.Errorf("read the last reminder: %w", appErr)
	}

	if last != nil {
		millis, err := strconv.ParseInt(string(last), 10, 64)
		if err != nil {
			return false, fmt.Errorf("the last reminder is damaged: %w", err)
		}

		if time.Since(time.UnixMilli(millis)) < wait {
			return false, nil
		}
	}

	now := strconv.FormatInt(time.Now().UnixMilli(), 10)

	recorded, appErr := r.server.KVSetWithOptions(key, []byte(now), model.PluginKVSetOptions{
		Atomic:          true,
		OldValue:        last,
		ExpireInSeconds: int64(pause / time.Second),
	})
	if appErr != nil {
		return false, fmt.Errorf("record a reminder: %w", appErr)
	}

	return recorded, nil
}

func text(username string, deadline time.Time) string {
	message := fmt.Sprintf("Hi @%s! Your account does not have two-factor authentication (2FA) yet. "+
		"It keeps your account safe even if someone learns your password, so please turn it on.", username)

	if !deadline.IsZero() {
		hours := int(math.Ceil(time.Until(deadline).Hours()))

		unit := "hours"
		if hours == 1 {
			unit = "hour"
		}

		message += fmt.Sprintf("\n\n**If it is still off in %d %s, you will be logged out.** "+
			"After that only an administrator can let you back in.", hours, unit)
	}

	return message + "\n\n" + steps
}

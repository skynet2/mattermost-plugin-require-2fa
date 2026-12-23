package main

import (
	"github.com/mattermost/mattermost/server/public/plugin"

	"github.com/skynet2/mattermost-plugin-require-2fa/pkg/app"
)

func main() {
	plugin.ClientMain(&app.Plugin{})
}

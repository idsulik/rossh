package main

import (
	"embed"
	"log"
	"os"

	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/idsulik/rossh/app"
	"github.com/idsulik/rossh/internal/cli"
)

// assets holds the built frontend, embedded into the binary.
//
//go:embed all:frontend/dist
var assets embed.FS

func main() {
	// With a subcommand (rossh hosts, rossh rotate, ...) rossh runs headless
	// and exits; without one it opens the app as before.
	if cli.IsCommand(os.Args[1:]) {
		cli.AttachConsole()
		os.Exit(cli.Main(os.Args[1:]))
	}

	a := application.New(application.Options{
		Name:        "rossh",
		Description: "Rotate SSH keys across servers",
		Services: []application.Service{
			application.NewService(app.New()),
		},
		Assets: application.AssetOptions{
			Handler: application.AssetFileServerFS(assets),
		},
		Mac: application.MacOptions{
			ApplicationShouldTerminateAfterLastWindowClosed: true,
		},
	})

	a.Window.NewWithOptions(application.WebviewWindowOptions{
		Title:     "rossh",
		Width:     1200,
		Height:    760,
		MinWidth:  1000,
		MinHeight: 680,
		URL:       "/",
	})

	if err := a.Run(); err != nil {
		log.Fatal(err)
	}
}

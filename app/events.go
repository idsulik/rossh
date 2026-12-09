package app

import (
	"github.com/wailsapp/wails/v3/pkg/application"

	"github.com/idsulik/rossh/internal/probe"
	"github.com/idsulik/rossh/internal/rotation"
)

// Events sent to the frontend. Their payload types are registered below, so
// the bindings generator emits typed event definitions for them.
const (
	// EventProbeHost carries one probe.HostResult as soon as a host has
	// been probed.
	EventProbeHost = "probe:host"
	// EventProbeDone carries the complete probe.Matrix when a probe run
	// ends.
	EventProbeDone = "probe:done"
	// EventJobUpdate carries a *rotation.Job snapshot after every change to
	// a job.
	EventJobUpdate = "job:update"
	// EventPrompt carries a Prompt the user must answer with AnswerPrompt.
	EventPrompt = "prompt"
	// EventPromptDone carries the ID of a prompt that no longer needs an
	// answer, because it was answered or its operation was cancelled. The
	// frontend closes the matching dialog.
	EventPromptDone = "prompt:done"
)

func init() {
	application.RegisterEvent[probe.HostResult](EventProbeHost)
	application.RegisterEvent[probe.Matrix](EventProbeDone)
	application.RegisterEvent[*rotation.Job](EventJobUpdate)
	application.RegisterEvent[Prompt](EventPrompt)
	application.RegisterEvent[string](EventPromptDone)
}

// emitFunc sends an event to the frontend.
type emitFunc func(name string, data any)

// wailsEmit emits through the running Wails application.
func wailsEmit(name string, data any) {
	if a := application.Get(); a != nil {
		a.Event.Emit(name, data)
	}
}

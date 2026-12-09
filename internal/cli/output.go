package cli

import (
	"fmt"
	"io"
	"slices"
	"strings"
	"sync"
	"text/tabwriter"
	"time"

	"github.com/idsulik/rossh/internal/rotation"
)

// progress prints the changes of the jobs being run to stderr: one line
// when a job starts and one per host state change.
type progress struct {
	w    io.Writer
	mu   sync.Mutex
	seen map[string]map[string]string // job ID -> host ID -> state and error
}

func newProgress(w io.Writer) *progress {
	return &progress{w: w, seen: map[string]map[string]string{}}
}

func (p *progress) event(ev rotation.Event) {
	if ev.Job == nil {
		return
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	hosts, ok := p.seen[ev.JobID]
	if !ok {
		hosts = map[string]string{}
		p.seen[ev.JobID] = hosts
		fmt.Fprintf(p.w, "Job %s (%s)\n", ev.JobID, jobKind(ev.Job))
	}
	for _, h := range ev.Job.Hosts {
		mark := string(h.State) + "\x00" + h.Error
		if hosts[h.HostID] == mark {
			continue
		}
		first := hosts[h.HostID] == ""
		hosts[h.HostID] = mark
		if first && h.State == rotation.HostPending {
			continue
		}
		line := fmt.Sprintf("  %s: %s", h.Alias, stateLabel(h.State))
		if h.Error != "" {
			line += " - " + h.Error
		}
		fmt.Fprintln(p.w, line)
	}
	for _, a := range ev.Job.Accounts {
		key := "account:" + a.AccountID
		mark := string(a.State) + "\x00" + a.Error
		if hosts[key] == mark {
			continue
		}
		first := hosts[key] == ""
		hosts[key] = mark
		if first && a.State == rotation.HostPending {
			continue
		}
		line := fmt.Sprintf("  %s (account): %s", a.Name, stateLabel(a.State))
		if a.Error != "" {
			line += " - " + a.Error
		}
		fmt.Fprintln(p.w, line)
	}
}

func jobKind(j *rotation.Job) string {
	switch {
	case j.IsRemove():
		return "remove " + j.RemoveFingerprint
	case j.IsGrant():
		return "grant " + grantSubject(j)
	}
	return "rotate " + j.OldKey.PrivatePath
}

// grantSubject names the keys of a grant job.
func grantSubject(j *rotation.Job) string {
	if j.Grant == nil {
		return ""
	}
	var fps []string
	for _, k := range j.Grant.Keys {
		fps = append(fps, k.Fingerprint)
	}
	return strings.Join(fps, ",")
}

func stateLabel(s rotation.HostState) string {
	return strings.ReplaceAll(string(s), "_", " ")
}

// jobDone reports whether every host and account target of a job is done.
// For a grant, a host that already had the keys with the requested options
// counts as done.
func jobDone(j *rotation.Job) bool {
	for _, h := range j.Hosts {
		if h.State != rotation.HostDone && !(j.IsGrant() && h.State == rotation.HostAlreadyPresent) {
			return false
		}
	}
	for _, a := range j.Accounts {
		if a.State != rotation.HostDone {
			return false
		}
	}
	return true
}

// printJob prints a job for people.
func printJob(w io.Writer, j *rotation.Job) {
	fmt.Fprintf(w, "Job      %s\n", j.ID)
	fmt.Fprintf(w, "Created  %s\n", j.CreatedAt.Local().Format(time.DateTime))
	fmt.Fprintf(w, "State    %s\n", stateLabelJob(j.State))
	switch {
	case j.IsRemove():
		fmt.Fprintf(w, "Removes  %s\n", j.RemoveFingerprint)
	case j.IsGrant() && j.Grant != nil:
		for _, k := range j.Grant.Keys {
			fmt.Fprintf(w, "Grants   %s (%s)\n", k.Fingerprint, k.Type)
			fmt.Fprintf(w, "Line     %s\n", k.Line)
		}
		if j.Grant.Expires != "" {
			fmt.Fprintf(w, "Expires  %s\n", j.Grant.Expires)
		}
		if j.Grant.From != "" {
			fmt.Fprintf(w, "From     %s\n", j.Grant.From)
		}
		if j.Grant.GitHubLogin != "" {
			fmt.Fprintf(w, "Source   GitHub user %s\n", j.Grant.GitHubLogin)
		}
		if j.Grant.Label != "" {
			fmt.Fprintf(w, "Label    %s\n", j.Grant.Label)
		}
	default:
		fmt.Fprintf(w, "Key      %s (%s, %s)\n", j.OldKey.PrivatePath, j.OldKey.Type, j.OldKey.Fingerprint)
		fmt.Fprintf(w, "New key  %s (%s)\n", j.NewFingerprint, j.NewType)
		if j.Finalize != nil && j.Finalize.LivePrivatePath != "" {
			fmt.Fprintf(w, "Live at  %s\n", j.Finalize.LivePrivatePath)
		}
	}
	if j.Reason != "" {
		reason := j.Reason
		if j.ReasonNote != "" {
			reason += " - " + j.ReasonNote
		}
		fmt.Fprintf(w, "Reason   %s\n", reason)
	}
	fmt.Fprintln(w)
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, "HOST\tID\tSTATE\tDETAIL")
	for _, h := range j.Hosts {
		fmt.Fprintf(tw, "%s\t%s\t%s\t%s\n", h.Alias, h.HostID, stateLabel(h.State), oneLine(h.Error))
	}
	tw.Flush()
	if len(j.Accounts) > 0 {
		fmt.Fprintln(w)
		tw = tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
		fmt.Fprintln(tw, "ACCOUNT\tID\tSTATE\tDETAIL")
		for _, a := range j.Accounts {
			fmt.Fprintf(tw, "%s (%s)\t%s\t%s\t%s\n", a.Name, a.Provider.Label(), a.AccountID, stateLabel(a.State), oneLine(a.Error))
		}
		tw.Flush()
	}
	for _, r := range j.GitReplacements {
		fmt.Fprintf(w, "Git account %s (%s): %s %s\n", r.AccountName, r.Provider, r.State, oneLine(r.Error))
	}
	for _, r := range j.CloudReplacements {
		fmt.Fprintf(w, "Cloud account %s (%s): %s %s\n", r.AccountName, r.Provider, r.State, oneLine(r.Error))
	}
	if next := nextStep(j); next != "" {
		fmt.Fprintf(w, "\n%s\n", next)
	}
}

func stateLabelJob(s rotation.JobState) string {
	return strings.ReplaceAll(string(s), "_", " ")
}

// nextStep suggests what to do with a job next.
func nextStep(j *rotation.Job) string {
	switch {
	case j.State == rotation.JobAwaitingFinalize && j.IsRotate():
		if jobDone(j) {
			return fmt.Sprintf("Next: rossh finish %s", j.ID)
		}
		return fmt.Sprintf("Not every host or account is done. Retry them in the app, roll them back (rossh rollback %s --host H or --account A), or finish anyway (rossh finish %s --force).", j.ID, j.ID)
	case j.State == rotation.JobRunning:
		return "The job was interrupted; resume it in the app."
	case j.IsGrant() && j.State == rotation.JobCompleted && slices.ContainsFunc(j.Hosts, func(h rotation.HostJob) bool { return rollbackable(j, h) }):
		return fmt.Sprintf("To take the access away again: rossh rollback %s (only the lines rossh added are removed).", j.ID)
	case j.State == rotation.JobFinalized && len(j.Accounts)+len(j.GitReplacements)+len(j.CloudReplacements) == 0:
		return fmt.Sprintf("Replace the old key on your accounts: rossh git sync %s, rossh cloud sync %s", j.ID, j.ID)
	}
	return ""
}

func oneLine(s string) string {
	return strings.Join(strings.Fields(s), " ")
}

// table returns a tabwriter for a human table on w.
func table(w io.Writer, header string) *tabwriter.Writer {
	tw := tabwriter.NewWriter(w, 0, 4, 2, ' ', 0)
	fmt.Fprintln(tw, header)
	return tw
}

package rotation

import (
	"errors"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/idsulik/rossh/internal/gitprov"
)

// v1Finalized is a finalised rotation job as rossh 1.0 wrote it: no kind,
// no gitReplacements.
const v1Finalized = `{
  "id": "20261208T060503Z-0a1b2c3d",
  "createdAt": "2026-12-08T06:05:03Z",
  "state": "finalized",
  "oldKey": {
    "privatePath": "/home/u/.ssh/id_ed25519",
    "publicPath": "/home/u/.ssh/id_ed25519.pub",
    "fingerprint": "SHA256:oldoldoldoldoldoldoldoldoldoldoldoldoldoldo",
    "type": "ed25519"
  },
  "newType": "ed25519",
  "newBits": 0,
  "stagedPath": "/home/u/.ssh/id_ed25519.rossh-new",
  "newFingerprint": "SHA256:newnewnewnewnewnewnewnewnewnewnewnewnewnewn",
  "newAuthorizedLine": "ssh-ed25519 AAAAC3NzaC1lZDI1NTE5AAAAIOMqqnkVzrm0SdG6UOoqKLsabgH5C9okWi0dh2l9GKJl user@laptop rossh 2026-12-08",
  "hosts": [],
  "finalize": {
    "archiveDir": "/home/u/.ssh/rossh-archive/20261208T060600Z",
    "livePrivatePath": "/home/u/.ssh/id_ed25519",
    "configStatus": "unchanged",
    "configEdits": null,
    "configBackups": null,
    "configError": "",
    "configUnrestored": null,
    "manualInstructions": "",
    "configReverted": false,
    "configRevertError": "",
    "agentUpdated": false,
    "agentError": "",
    "forced": false,
    "forcedHosts": null,
    "deletedArchiveDir": ""
  },
  "revertedKeyDir": "",
  "reason": "",
  "reasonNote": ""
}
`

const v1ID = "20261208T060503Z-0a1b2c3d"

func writeV1(t *testing.T) *Store {
	t.Helper()
	dir := t.TempDir()
	if err := os.WriteFile(filepath.Join(dir, v1ID+".json"), []byte(v1Finalized), 0o600); err != nil {
		t.Fatal(err)
	}
	return &Store{Dir: dir}
}

func TestV1JobLoadsAndSavesWithoutGitReplacements(t *testing.T) {
	st := writeV1(t)
	j, err := st.Load(v1ID)
	if err != nil {
		t.Fatal(err)
	}
	if j.Kind != JobKindRotate || j.GitReplacements != nil {
		t.Fatalf("job %+v", j)
	}
	if err := CheckGitSync(j); err != nil {
		t.Fatalf("a finalised v1 job should allow Git sync: %v", err)
	}
	if got := j.LiveKeyPath(); got != "/home/u/.ssh/id_ed25519" {
		t.Fatalf("LiveKeyPath = %q", got)
	}
	// Saving it again does not add the field.
	if err := st.Save(j); err != nil {
		t.Fatal(err)
	}
	data, _ := os.ReadFile(filepath.Join(st.Dir, v1ID+".json"))
	if strings.Contains(string(data), "gitReplacements") {
		t.Fatalf("saved job gained gitReplacements:\n%s", data)
	}
}

func TestRecordGitReplacementUpsertsPerAccount(t *testing.T) {
	st := writeV1(t)
	var events []Event
	e := &Engine{Store: st, OnEvent: func(ev Event) { events = append(events, ev) }}
	at := time.Date(2026, 12, 8, 10, 0, 0, 0, time.UTC)

	if _, err := e.RecordGitReplacement(v1ID, gitprov.Replacement{AccountID: "a1", State: gitprov.ReplaceAdding, UpdatedAt: at}); err != nil {
		t.Fatal(err)
	}
	if _, err := e.RecordGitReplacement(v1ID, gitprov.Replacement{AccountID: "a2", State: gitprov.ReplaceNotFound, UpdatedAt: at}); err != nil {
		t.Fatal(err)
	}
	job, err := e.RecordGitReplacement(v1ID, gitprov.Replacement{AccountID: "a1", State: gitprov.ReplacePartial, OldKeyIDs: []string{"7"}, Error: "verify failed", UpdatedAt: at})
	if err != nil {
		t.Fatal(err)
	}
	if len(job.GitReplacements) != 2 || job.GitReplacements[0].State != gitprov.ReplacePartial || job.GitReplacements[1].AccountID != "a2" {
		t.Fatalf("replacements = %+v", job.GitReplacements)
	}
	loaded, err := st.Load(v1ID)
	if err != nil {
		t.Fatal(err)
	}
	r, ok := loaded.GitReplacement("a1")
	if !ok || r.State != gitprov.ReplacePartial || r.Error != "verify failed" || r.OldKeyIDs[0] != "7" {
		t.Fatalf("stored record = %+v, %v", r, ok)
	}
	if len(events) != 3 || events[2].Job == nil || len(events[2].Job.GitReplacements) != 2 {
		t.Fatalf("events = %d", len(events))
	}
	// The event snapshot is a copy.
	events[2].Job.GitReplacements[0].OldKeyIDs[0] = "changed"
	if again, _ := st.Load(v1ID); again.GitReplacements[0].OldKeyIDs[0] != "7" {
		t.Fatal("event snapshot shares memory with the job")
	}
	if c := loaded.Clone(); &c.GitReplacements[0] == &loaded.GitReplacements[0] {
		t.Fatal("Clone shares GitReplacements")
	}
}

func TestRecordGitReplacementRefusesUnfinishedAndRemoveJobs(t *testing.T) {
	st := writeV1(t)
	j, _ := st.Load(v1ID)
	e := &Engine{Store: st}

	j.State = JobAwaitingFinalize
	j.Finalize = nil
	if err := st.Save(j); err != nil {
		t.Fatal(err)
	}
	if _, err := e.RecordGitReplacement(v1ID, gitprov.Replacement{AccountID: "a"}); err == nil {
		t.Fatal("recorded on an unfinished rotation")
	}

	j.State = JobReverted
	st.Save(j)
	if _, err := e.RecordGitReplacement(v1ID, gitprov.Replacement{AccountID: "a"}); err == nil {
		t.Fatal("recorded on a reverted rotation")
	}

	j.Kind, j.State = JobKindRemove, JobCompleted
	st.Save(j)
	if _, err := e.RecordGitReplacement(v1ID, gitprov.Replacement{AccountID: "a"}); !errors.Is(err, ErrNotApplicable) {
		t.Fatalf("remove job: %v", err)
	}

	if _, err := (&Engine{Store: st}).RecordGitReplacement(v1ID, gitprov.Replacement{}); err == nil {
		t.Fatal("recorded without an account")
	}
}

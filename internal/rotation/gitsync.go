package rotation

import (
	"errors"
	"fmt"

	"github.com/idsulik/rossh/internal/gitprov"
)

// CheckGitSync reports whether the old key of job can be replaced on Git
// hosting accounts: only a finalised rotation can, since only then is the
// new key the live local key.
func CheckGitSync(job *Job) error {
	if !job.IsRotate() {
		return fmt.Errorf("%w: job %s is a %s job and has no new key for Git accounts", ErrNotApplicable, job.ID, job.Kind)
	}
	if job.State != JobFinalized || job.Finalize == nil {
		return fmt.Errorf("job %s is %s; finish the rotation before replacing the key on Git accounts", job.ID, job.State)
	}
	if job.NewAuthorizedLine == "" || job.NewFingerprint == "" || job.OldKey.Fingerprint == "" {
		return fmt.Errorf("job %s does not record both keys", job.ID)
	}
	return nil
}

// LiveKeyPath returns where the new private key of a finalised rotation
// lives: the path finalisation moved it to.
func (j *Job) LiveKeyPath() string {
	if j.Finalize != nil && j.Finalize.LivePrivatePath != "" {
		return j.Finalize.LivePrivatePath
	}
	return j.OldKey.PrivatePath
}

// GitReplacement returns the record for accountID, if there is one.
func (j *Job) GitReplacement(accountID string) (gitprov.Replacement, bool) {
	for _, r := range j.GitReplacements {
		if r.AccountID == accountID {
			return r.Clone(), true
		}
	}
	return gitprov.Replacement{}, false
}

// RecordGitReplacement stores rec in job jobID, in place of any earlier
// record for the same account, saves the job and emits an event. It needs
// only Store (and OnEvent, if events are wanted). With Locks it holds the
// job's cross-process lock while it loads and saves the job; within this
// process the caller must make sure no other operation changes the job at
// the same time.
func (e *Engine) RecordGitReplacement(jobID string, rec gitprov.Replacement) (*Job, error) {
	if e.Store == nil {
		return nil, errors.New("rotation: RecordGitReplacement needs a Store")
	}
	if rec.AccountID == "" {
		return nil, errors.New("the replacement has no account")
	}
	unlock, err := e.lockJobFile(jobID)
	if err != nil {
		return nil, err
	}
	defer unlock()
	job, err := e.Store.Load(jobID)
	if err != nil {
		return nil, err
	}
	if err := CheckGitSync(job); err != nil {
		return nil, err
	}
	rec = rec.Clone()
	replaced := false
	for i := range job.GitReplacements {
		if job.GitReplacements[i].AccountID == rec.AccountID {
			job.GitReplacements[i] = rec
			replaced = true
			break
		}
	}
	if !replaced {
		job.GitReplacements = append(job.GitReplacements, rec)
	}
	r := &run{e: e, job: job}
	if err := r.save(); err != nil {
		return nil, err
	}
	return job.Clone(), nil
}

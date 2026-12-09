package rotation

import (
	"errors"
	"fmt"

	"github.com/idsulik/rossh/internal/cloud"
)

// CheckCloudSync reports whether the old key of job can be replaced in
// cloud accounts' key lists: only a finalised rotation can, since only then
// is the new key the live local key.
func CheckCloudSync(job *Job) error {
	if !job.IsRotate() {
		return fmt.Errorf("%w: job %s is a %s job and has no new key for cloud accounts", ErrNotApplicable, job.ID, job.Kind)
	}
	if job.State != JobFinalized || job.Finalize == nil {
		return fmt.Errorf("job %s is %s; finish the rotation before replacing the key in cloud accounts", job.ID, job.State)
	}
	if job.NewAuthorizedLine == "" || job.NewFingerprint == "" || job.OldKey.Fingerprint == "" {
		return fmt.Errorf("job %s does not record both keys", job.ID)
	}
	return nil
}

// CloudReplacement returns the record for accountID, if there is one.
func (j *Job) CloudReplacement(accountID string) (cloud.Replacement, bool) {
	for _, r := range j.CloudReplacements {
		if r.AccountID == accountID {
			return r.Clone(), true
		}
	}
	return cloud.Replacement{}, false
}

// RecordCloudReplacement stores rec in job jobID, in place of any earlier
// record for the same account, saves the job and emits an event. With
// Locks it holds the job's cross-process lock while it loads and saves the
// job; within this process the caller must make sure no other operation
// changes the job at the same time.
func (e *Engine) RecordCloudReplacement(jobID string, rec cloud.Replacement) (*Job, error) {
	if e.Store == nil {
		return nil, errors.New("rotation: RecordCloudReplacement needs a Store")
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
	if err := CheckCloudSync(job); err != nil {
		return nil, err
	}
	rec = rec.Clone()
	replaced := false
	for i := range job.CloudReplacements {
		if job.CloudReplacements[i].AccountID == rec.AccountID {
			job.CloudReplacements[i] = rec
			replaced = true
			break
		}
	}
	if !replaced {
		job.CloudReplacements = append(job.CloudReplacements, rec)
	}
	r := &run{e: e, job: job}
	if err := r.save(); err != nil {
		return nil, err
	}
	return job.Clone(), nil
}

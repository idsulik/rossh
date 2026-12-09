package rotation

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
)

// Store persists jobs as <Dir>/<id>.json, where Dir is normally
// <DataDir>/jobs. Every write is atomic: a temporary file in the same
// directory is synced and then renamed over the job file, so a crash leaves
// either the previous or the new version.
type Store struct{ Dir string }

// jobIDRe is the shape of job IDs; it keeps IDs from naming other paths.
var jobIDRe = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9_-]*$`)

func (s *Store) path(id string) (string, error) {
	if s.Dir == "" {
		return "", errors.New("job store has no directory")
	}
	if !jobIDRe.MatchString(id) {
		return "", fmt.Errorf("invalid job ID %q", id)
	}
	return filepath.Join(s.Dir, id+".json"), nil
}

// Save writes j atomically.
func (s *Store) Save(j *Job) error {
	p, err := s.path(j.ID)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(j, "", "  ")
	if err != nil {
		return fmt.Errorf("encode job %s: %w", j.ID, err)
	}
	data = append(data, '\n')

	if err := os.MkdirAll(s.Dir, 0o700); err != nil {
		return fmt.Errorf("create job directory: %w", err)
	}
	tmp, err := os.CreateTemp(s.Dir, "."+j.ID+".json.tmp-*")
	if err != nil {
		return fmt.Errorf("save job %s: %w", j.ID, err)
	}
	tmpName := tmp.Name()
	ok := false
	defer func() {
		if !ok {
			tmp.Close()
			os.Remove(tmpName)
		}
	}()
	// CreateTemp creates the file with mode 0600; on Windows the inherited
	// ACL of the data directory applies.
	if _, err := tmp.Write(data); err != nil {
		return fmt.Errorf("save job %s: %w", j.ID, err)
	}
	if err := tmp.Sync(); err != nil {
		return fmt.Errorf("save job %s: %w", j.ID, err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("save job %s: %w", j.ID, err)
	}
	if err := os.Rename(tmpName, p); err != nil {
		return fmt.Errorf("save job %s: %w", j.ID, err)
	}
	ok = true
	return nil
}

// Load reads the job with the given ID.
func (s *Store) Load(id string) (*Job, error) {
	p, err := s.path(id)
	if err != nil {
		return nil, err
	}
	return readJob(p)
}

func readJob(p string) (*Job, error) {
	data, err := os.ReadFile(p)
	if err != nil {
		return nil, fmt.Errorf("read job: %w", err)
	}
	var j Job
	if err := json.Unmarshal(data, &j); err != nil {
		return nil, fmt.Errorf("parse job %s: %w", p, err)
	}
	if j.Kind == "" {
		j.Kind = JobKindRotate // written by rossh 1.0
	}
	return &j, nil
}

// List returns every stored job, newest first. A missing directory yields
// an empty list; an unreadable job file is an error.
func (s *Store) List() ([]*Job, error) {
	if s.Dir == "" {
		return nil, errors.New("job store has no directory")
	}
	entries, err := os.ReadDir(s.Dir)
	if errors.Is(err, fs.ErrNotExist) {
		return nil, nil
	}
	if err != nil {
		return nil, fmt.Errorf("list jobs: %w", err)
	}
	var jobs []*Job
	for _, e := range entries {
		name := e.Name()
		id, isJSON := strings.CutSuffix(name, ".json")
		if !isJSON || !e.Type().IsRegular() || !jobIDRe.MatchString(id) {
			continue // temporary files and anything else
		}
		j, err := readJob(filepath.Join(s.Dir, name))
		if err != nil {
			return nil, err
		}
		jobs = append(jobs, j)
	}
	sort.SliceStable(jobs, func(a, b int) bool {
		if !jobs[a].CreatedAt.Equal(jobs[b].CreatedAt) {
			return jobs[a].CreatedAt.After(jobs[b].CreatedAt)
		}
		return jobs[a].ID > jobs[b].ID
	})
	return jobs, nil
}

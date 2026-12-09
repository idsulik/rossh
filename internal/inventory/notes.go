package inventory

import (
	"encoding/json"
	"errors"
	"fmt"
	"io/fs"
	"os"
	"strings"
	"sync"
	"unicode/utf8"
)

// MaxNoteLength is the longest host note, in characters.
const MaxNoteLength = 200

const notesFileVersion = 1

// NoteStore keeps short free-text notes about hosts, keyed by host ID, in a
// JSON file of rossh's own. It never touches ssh_config. It is safe for
// concurrent use within one process.
type NoteStore struct {
	Path string

	mu sync.Mutex
}

type notesFile struct {
	Version int               `json:"version"`
	Notes   map[string]string `json:"notes"`
}

// NormalizeNote trims a note and folds line breaks into spaces. It fails if
// the result is longer than MaxNoteLength characters.
func NormalizeNote(note string) (string, error) {
	note = strings.Join(strings.Fields(note), " ")
	if n := utf8.RuneCountInString(note); n > MaxNoteLength {
		return "", fmt.Errorf("the note is %d characters long; the limit is %d", n, MaxNoteLength)
	}
	return note, nil
}

// List returns every note by host ID. A missing file means no notes.
func (s *NoteStore) List() (map[string]string, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.load()
}

// Set stores the note for hostID, or removes it when note is empty after
// normalisation.
func (s *NoteStore) Set(hostID, note string) error {
	if strings.TrimSpace(hostID) == "" {
		return errors.New("host note: no host given")
	}
	note, err := NormalizeNote(note)
	if err != nil {
		return err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	notes, err := s.load()
	if err != nil {
		return err
	}
	if notes[hostID] == note {
		return nil
	}
	if note == "" {
		delete(notes, hostID)
	} else {
		notes[hostID] = note
	}
	data, err := json.MarshalIndent(notesFile{Version: notesFileVersion, Notes: notes}, "", "  ")
	if err != nil {
		return fmt.Errorf("encode host notes: %w", err)
	}
	if err := writeAtomic(s.Path, append(data, '\n')); err != nil {
		return fmt.Errorf("write host notes: %w", err)
	}
	return nil
}

func (s *NoteStore) load() (map[string]string, error) {
	if s.Path == "" {
		return nil, errors.New("host note store has no path")
	}
	data, err := os.ReadFile(s.Path)
	if errors.Is(err, fs.ErrNotExist) {
		return map[string]string{}, nil
	}
	if err != nil {
		return nil, fmt.Errorf("read host notes: %w", err)
	}
	var f notesFile
	if err := json.Unmarshal(data, &f); err != nil {
		return nil, fmt.Errorf("parse host notes %s: %w", s.Path, err)
	}
	if f.Version > notesFileVersion {
		return nil, fmt.Errorf("host notes %s: unsupported version %d", s.Path, f.Version)
	}
	if f.Notes == nil {
		f.Notes = map[string]string{}
	}
	return f.Notes, nil
}

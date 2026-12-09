package app

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"fmt"
	"sync"

	"golang.org/x/crypto/ssh"

	"github.com/idsulik/rossh/internal/keys"
)

// PromptKind is the kind of question a Prompt asks.
type PromptKind string

const (
	// PromptPassphrase asks for the passphrase of the key at KeyPath.
	PromptPassphrase PromptKind = "passphrase"
	// PromptHostKey asks whether to trust the unknown host key of Host,
	// identified by Fingerprint.
	PromptHostKey PromptKind = "hostkey"
)

// Prompt is a question for the user. The frontend shows it when it receives
// EventPrompt and answers it with App.AnswerPrompt.
type Prompt struct {
	ID          string     `json:"id"`
	Kind        PromptKind `json:"kind"`
	Host        string     `json:"host"`
	KeyPath     string     `json:"keyPath"`
	Fingerprint string     `json:"fingerprint"`
	Attempt     int        `json:"attempt"`
}

var (
	// ErrUnknownPrompt is returned by Answer for a prompt that does not
	// exist or no longer waits for an answer.
	ErrUnknownPrompt = errors.New("the prompt is no longer waiting for an answer")
	// ErrPromptDeclined is returned when the user dismisses a passphrase
	// prompt. It is keys.ErrPassphraseCancelled, so the core can recognise
	// it.
	ErrPromptDeclined = keys.ErrPassphraseCancelled
)

type answer struct {
	accept bool
	secret string
}

// Broker routes prompts from the core to the frontend and answers back. It
// backs both keys.PassphraseFunc and hostkeys.PromptFunc. Answers, which may
// hold passphrases, are never logged or stored.
type Broker struct {
	emit    func(Prompt)
	done    func(id string)
	mu      sync.Mutex
	pending map[string]chan answer
}

// NewBroker returns a broker that shows prompts with emit and reports
// prompts that no longer need an answer with done. done may be nil.
func NewBroker(emit func(Prompt), done func(id string)) *Broker {
	return &Broker{emit: emit, done: done, pending: map[string]chan answer{}}
}

// Ask shows p (with a fresh ID) and blocks until it is answered through
// Answer or ctx is done.
func (b *Broker) Ask(ctx context.Context, p Prompt) (accept bool, secret string, err error) {
	if err := ctx.Err(); err != nil {
		return false, "", err
	}
	id, err := newPromptID()
	if err != nil {
		return false, "", err
	}
	p.ID = id
	ch := make(chan answer, 1)
	b.mu.Lock()
	b.pending[id] = ch
	b.mu.Unlock()

	if b.emit != nil {
		b.emit(p)
	}

	select {
	case a := <-ch:
		b.finished(id)
		return a.accept, a.secret, nil
	case <-ctx.Done():
		b.mu.Lock()
		delete(b.pending, id)
		b.mu.Unlock()
		b.finished(id)
		return false, "", ctx.Err()
	}
}

// Answer delivers the user's answer to the prompt with the given ID.
func (b *Broker) Answer(id string, accept bool, secret string) error {
	b.mu.Lock()
	ch, ok := b.pending[id]
	delete(b.pending, id)
	b.mu.Unlock()
	if !ok {
		return ErrUnknownPrompt
	}
	ch <- answer{accept: accept, secret: secret}
	return nil
}

func (b *Broker) finished(id string) {
	if b.done != nil {
		b.done(id)
	}
}

// Passphrase implements keys.PassphraseFunc. Declining the prompt fails the
// operation that needed the key.
func (b *Broker) Passphrase(ctx context.Context, privatePath string, attempt int) ([]byte, error) {
	ok, secret, err := b.Ask(ctx, Prompt{Kind: PromptPassphrase, KeyPath: privatePath, Attempt: attempt})
	if err != nil {
		return nil, err
	}
	if !ok {
		return nil, fmt.Errorf("passphrase for %s: %w", privatePath, ErrPromptDeclined)
	}
	return []byte(secret), nil
}

// HostKey implements hostkeys.PromptFunc.
func (b *Broker) HostKey(ctx context.Context, host string, key ssh.PublicKey) (bool, error) {
	ok, _, err := b.Ask(ctx, Prompt{Kind: PromptHostKey, Host: host, Fingerprint: ssh.FingerprintSHA256(key)})
	return ok, err
}

func newPromptID() (string, error) {
	var b [8]byte
	if _, err := rand.Read(b[:]); err != nil {
		return "", fmt.Errorf("generate prompt ID: %w", err)
	}
	return hex.EncodeToString(b[:]), nil
}

package secrets

import (
	"errors"
	"fmt"

	"github.com/zalando/go-keyring"
)

// System is the Store backed by the OS secret store, through
// github.com/zalando/go-keyring, under service Service. Errors never carry
// the secret or the store's raw output.
type System struct{}

// Get implements Store.
func (System) Get(key string) (string, error) {
	v, err := keyring.Get(Service, key)
	if errors.Is(err, keyring.ErrNotFound) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", fmt.Errorf("%w (read failed)", ErrUnavailable)
	}
	return v, nil
}

// Set implements Store.
func (System) Set(key, secret string) error {
	if err := keyring.Set(Service, key, secret); err != nil {
		if errors.Is(err, keyring.ErrSetDataTooBig) {
			return errors.New("the token is too long for the system secret store")
		}
		return fmt.Errorf("%w (write failed)", ErrUnavailable)
	}
	return nil
}

// Delete implements Store.
func (System) Delete(key string) error {
	err := keyring.Delete(Service, key)
	if err == nil || errors.Is(err, keyring.ErrNotFound) {
		return nil
	}
	return fmt.Errorf("%w (delete failed)", ErrUnavailable)
}

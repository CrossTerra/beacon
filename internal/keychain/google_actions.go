package keychain

import (
	"encoding/json"
	"errors"
	"os"

	"github.com/CrossTerra/beacon/internal/vault"
)

func GoogleCollectorClientID(dir, account string, revoking Secret) (string, error) {
	value, err := vault.GoogleCollectorClient(dir, account, revoking.value)
	if errors.Is(err, os.ErrNotExist) {
		return "", ErrNotFound
	}
	if err != nil {
		return "", err
	}
	client := Secret{value: []byte(value)}
	defer client.Clear()
	return client.OAuthClientID()
}

// GoogleActionsRead is the unattended slot's value, still redacted. Store only the OAuth
// client and the read refresh grant here; never the write grant or an access token.
func GoogleActionsRead(client, refresh Secret) (Secret, error) {
	if _, err := client.OAuthClientID(); err != nil || !ActionToken(refresh) {
		return Secret{}, errActionCredential
	}
	b, err := json.Marshal(googleReadValue{Client: client.value, Read: refresh.value})
	return Secret{value: b}, err
}

type googleReadValue struct {
	Client []byte `json:"client"`
	Read   []byte `json:"read"`
}

func (s Secret) OpenGoogleActionsRead() (client, refresh Secret, err error) {
	var v googleReadValue
	err = json.Unmarshal(s.value, &v)
	client, refresh = Secret{value: v.Client}, Secret{value: v.Read}
	if _, clientErr := client.OAuthClientID(); err != nil || clientErr != nil || !ActionToken(refresh) {
		client.Clear()
		refresh.Clear()
		return Secret{}, Secret{}, errActionCredential
	}
	return client, refresh, nil
}

func DeleteGoogleActionsRead(dir, account string, slot Secret) error {
	err := vault.DeleteGoogleActionRead(dir, account, string(slot.value))
	if errors.Is(err, os.ErrNotExist) {
		return ErrNotFound
	}
	return err
}

func StoreGoogleActionsRead(dir, account string, slot Secret) error {
	return vault.PutMissing(dir, vault.GoogleActionReadBinding(account), string(slot.value))
}

func ReadGoogleActions(dir, account string) (Secret, error) {
	value, err := vault.GoogleActionRead(dir, account)
	if errors.Is(err, os.ErrNotExist) {
		return Secret{}, ErrNotFound
	}
	return Secret{value: []byte(value)}, err
}

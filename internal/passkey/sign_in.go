package passkey

import (
	"encoding/json"
	"errors"
	"os"
	"path/filepath"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/webauthn"
)

// ErrNotEnrolled means there is no active passkey in the journal.
var ErrNotEnrolled = errors.New("passkey not enrolled")

// SignInCredential returns only the verifier's public credential for the active
// enrollment at this RP. It does not read or check the write vault.
func SignInCredential(dir string, rp webauthn.RelyingParty) (webauthn.Credential, error) {
	added, reset, err := approval.PasskeyMarks(dir)
	if err != nil {
		return webauthn.Credential{}, err
	}
	if added <= reset {
		return webauthn.Credential{}, ErrNotEnrolled
	}
	f, err := approval.OpenPrivate(filepath.Join(dir, "passkeys.json"), os.O_RDONLY)
	if err != nil {
		return webauthn.Credential{}, err
	}
	defer f.Close()
	var stored struct {
		Origin      string `json:"origin"`
		RPID        string `json:"rp_id"`
		Credentials []struct {
			ID        []byte `json:"id"`
			COSE      []byte `json:"cose"`
			SignCount uint32 `json:"sign_count"`
		} `json:"credentials"`
	}
	if err := json.NewDecoder(f).Decode(&stored); err != nil || stored.Origin != rp.Origin || stored.RPID != rp.ID ||
		len(stored.Credentials) != 1 || len(stored.Credentials[0].ID) == 0 {
		return webauthn.Credential{}, errors.New("passkey store refused")
	}
	c := stored.Credentials[0]
	return webauthn.Credential{ID: c.ID, COSEKey: c.COSE, SignCount: c.SignCount}, nil
}

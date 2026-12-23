package localstate

import (
	"bytes"
	"errors"
	"io"
	"os"
	"path/filepath"

	"go.yaml.in/yaml/v3"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/config"
	"github.com/CrossTerra/beacon/internal/seal"
)

// The person edits copies of the paired collector's rules and private list (DEC-131). The collector keeps
// running the applied, pinned policy until `beacon rules apply` publishes the edit.
const (
	pairedEditDir     = "edit"
	pairedEditPrivate = "private.yaml"
)

// ErrPairedEditPrivate reports an edited file that is not a regular 0600 file owned by this user.
var ErrPairedEditPrivate = errors.New("the edited rules files must be regular files owned by you with mode 600")

// PairedEditPaths are the edited rules and private list of a paired collector.
func PairedEditPaths(dir string) (rules, private string) {
	edit := filepath.Join(filepath.Dir(PairedCollectorPath(dir)), pairedEditDir)
	return filepath.Join(edit, signalRules), filepath.Join(edit, pairedEditPrivate)
}

// PairedEdit is the person's edited policy. Exists is false when neither file is present.
type PairedEdit struct {
	Exists  bool
	Rules   []byte
	Private seal.OwnerList
}

// ReadPairedEdit reads both edited files. One present without the other is an error, so a half-made edit is
// never applied as an empty list or empty rules.
func ReadPairedEdit(dir string) (PairedEdit, error) {
	rulesPath, privatePath := PairedEditPaths(dir)
	if _, err := approval.CheckPrivate(filepath.Dir(rulesPath), os.ModeDir|0o700); errors.Is(err, os.ErrNotExist) {
		return PairedEdit{}, nil
	} else if err != nil {
		return PairedEdit{}, ErrPairedEditPrivate
	}
	body, rulesErr := readPairedEditFile(rulesPath)
	private, privateErr := readPairedEditFile(privatePath)
	if errors.Is(rulesErr, os.ErrNotExist) && errors.Is(privateErr, os.ErrNotExist) {
		return PairedEdit{}, nil
	}
	if err := errors.Join(rulesErr, privateErr); err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return PairedEdit{}, errors.New("edit both rules.yaml and private.yaml together; run beacon rules edit to recreate the missing one")
		}
		return PairedEdit{}, err
	}
	list, err := ParsePrivateList(private)
	if err != nil {
		return PairedEdit{}, err
	}
	return PairedEdit{Exists: true, Rules: body, Private: list}, nil
}

func readPairedEditFile(path string) ([]byte, error) {
	f, err := approval.OpenPrivate(path, os.O_RDONLY)
	if errors.Is(err, os.ErrNotExist) {
		return nil, err
	}
	if err != nil {
		return nil, ErrPairedEditPrivate
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, collectorFileLimit+1))
	if err != nil {
		return nil, err
	}
	if len(b) > collectorFileLimit {
		return nil, errors.New("an edited rules file is larger than 1 MiB")
	}
	return b, nil
}

// ParsePrivateList reads a private list in the shape of the config's seal.owner: words, senders and labels.
func ParsePrivateList(b []byte) (seal.OwnerList, error) {
	var list seal.OwnerList
	if len(bytes.TrimSpace(b)) == 0 {
		return list, nil
	}
	dec := yaml.NewDecoder(bytes.NewReader(b))
	dec.KnownFields(true)
	if err := dec.Decode(&list); errors.Is(err, io.EOF) {
		return list, nil // only comments
	} else if err != nil {
		return seal.OwnerList{}, errors.New("private.yaml: " + err.Error())
	}
	var extra yaml.Node
	if err := dec.Decode(&extra); !errors.Is(err, io.EOF) {
		return seal.OwnerList{}, errors.New("private.yaml holds more than one YAML document")
	}
	if err := list.Validate(); err != nil {
		return seal.OwnerList{}, errors.New("private.yaml: " + err.Error())
	}
	return list, nil
}

// MarshalPrivateList writes a private list as ParsePrivateList reads it.
func MarshalPrivateList(list seal.OwnerList) ([]byte, error) {
	if list.Empty() {
		return []byte("# words: [salary, {exact: PIP}]\n# senders: [example.com]\n# labels: [HR]\n"), nil
	}
	return yaml.Marshal(list)
}

// WritePairedEdit replaces both edited files with the given policy. Caller holds LockCollectorSetup.
func WritePairedEdit(dir string, rules []byte, list seal.OwnerList) error {
	rulesPath, privatePath := PairedEditPaths(dir)
	private, err := MarshalPrivateList(list)
	if err != nil {
		return err
	}
	if _, err := approval.CheckPrivate(filepath.Dir(filepath.Dir(rulesPath)), os.ModeDir|0o700); err != nil {
		return err
	}
	if err := approval.PrivateDir(filepath.Dir(rulesPath)); err != nil {
		return ErrPairedEditPrivate
	}
	if err := approval.WritePrivate(rulesPath, rules); err != nil {
		return err
	}
	return approval.WritePrivate(privatePath, private)
}

// PairedEditPending reports whether the edited files differ from the applied policy of c. applied reads the applied
// rules; it is called only when an edit exists.
func PairedEditPending(dir string, c *config.Config, applied func() ([]byte, error)) (bool, error) {
	edit, err := ReadPairedEdit(dir)
	if err != nil || !edit.Exists {
		return false, err
	}
	rules, err := applied()
	if err != nil {
		return false, err
	}
	return !SamePolicy(rules, c.Seal.Owner, edit.Rules, edit.Private), nil
}

// SamePolicy compares exact rules bytes and the private list's entries in order.
func SamePolicy(rulesA []byte, listA seal.OwnerList, rulesB []byte, listB seal.OwnerList) bool {
	a, errA := approval.RulesPrivateJSON(listA)
	b, errB := approval.RulesPrivateJSON(listB)
	return errA == nil && errB == nil && bytes.Equal(rulesA, rulesB) && bytes.Equal(a, b)
}

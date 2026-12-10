package vault

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"io"
	"strings"
)

func actionReadBinding(b Binding) bool {
	return (b.Service == "github" || b.Service == "jira") && (b.Use == "read" || strings.HasPrefix(b.Use, "read:"))
}

// ActionReadReceipt authenticates a just-saved credential without another
// database decode. The credential is never written to the receipt.
func ActionReadReceipt(dir string, b Binding, saved string) (string, error) {
	if !actionReadBinding(b) || saved == "" {
		return "", ErrConflict
	}
	key, err := readKeyFile(dir)
	if err != nil {
		return "", err
	}
	defer clear(key)
	return actionReadReceipt(key, b, saved), nil
}

func actionReadReceipt(key []byte, b Binding, secret string) string {
	m := hmac.New(sha256.New, key)
	fmt.Fprintf(m, "Beacon provider read receipt v3\n%q\n%q\n%q\n%q\n%q\n", b.Service, b.Origin, b.Account, b.Workspace, b.Use)
	_, _ = io.WriteString(m, secret)
	return "v3:" + hex.EncodeToString(m.Sum(nil))
}

// ActionReadReceipts opens one snapshot for all configured read slots. A
// missing key in the result means no matching entry; an empty value means an
// ambiguous or unusable entry. None of the credentials leave this function.
func ActionReadReceipts(dir string, bindings []Binding) (map[Binding]string, error) {
	for _, b := range bindings {
		if !actionReadBinding(b) {
			return nil, ErrConflict
		}
	}
	body, _, err := readDB(dir)
	if err != nil {
		return nil, err
	}
	key, err := readKeyFile(dir)
	if err != nil {
		return nil, err
	}
	defer clear(key)
	db, err := decode(body, key)
	if err != nil || db.UnlockProtectedEntries() != nil {
		return nil, ErrUnreadable
	}
	group := beaconGroup(db)
	receipts := make(map[Binding]string, len(bindings))
	for _, b := range bindings {
		matches := find(group, b)
		switch {
		case len(matches) == 0:
			continue
		case len(matches) > 1 || duplicateEntryFields(matches[0]) || matches[0].Get(pairCommit) != nil:
			receipts[b] = ""
		case matches[0].GetPassword() == "":
			receipts[b] = ""
		default:
			receipts[b] = actionReadReceipt(key, b, matches[0].GetPassword())
		}
	}
	return receipts, nil
}

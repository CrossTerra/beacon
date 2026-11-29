package vault

import (
	"context"
	"encoding/hex"
	"errors"
	"net"
	"os"
	"path/filepath"
	"strings"
	"time"

	"github.com/godbus/dbus/v5"
)

const service = "org.freedesktop.secrets"
const secretAPI = "org.freedesktop.Secret."

type itemSecret struct {
	Session dbus.ObjectPath
	Params  []byte
	Value   []byte
	Type    string
}

func excludeFromBackup(string) error { return nil }

// Accept a single local endpoint, not a D-Bus transport or fallback list. Secret Service uses
// a plain session, so neither loading nor saving a key must be able to dial a network bus.
func sessionBusSocket(addr, runtimeDir string) (string, error) {
	if addr == "" {
		if !filepath.IsAbs(runtimeDir) || strings.ContainsRune(runtimeDir, 0) {
			return "", ErrKeyMissing
		}
		return filepath.Join(runtimeDir, "bus"), nil
	}
	fields, ok := strings.CutPrefix(addr, "unix:")
	if !ok || strings.Contains(fields, ";") {
		return "", ErrKeyMissing
	}
	var socket string
	var guid bool
	for field := range strings.SplitSeq(fields, ",") {
		key, raw, ok := strings.Cut(field, "=")
		value, err := dbus.UnescapeBusAddressValue(raw)
		if !ok || err != nil || value == "" || strings.ContainsRune(value, 0) {
			return "", ErrKeyMissing
		}
		switch key {
		case "path", "abstract":
			if socket != "" || key == "path" && !filepath.IsAbs(value) {
				return "", ErrKeyMissing
			}
			socket = value
			if key == "abstract" {
				socket = "@" + value // Linux abstract Unix socket
			}
		case "guid":
			// The bus may include a GUID in the address; it is not server authentication.
			if guid || len(value) != 32 {
				return "", ErrKeyMissing
			}
			if _, err := hex.DecodeString(value); err != nil {
				return "", ErrKeyMissing
			}
			guid = true
		default:
			return "", ErrKeyMissing
		}
	}
	if socket == "" {
		return "", ErrKeyMissing
	}
	return socket, nil
}

func sessionBus(ctx context.Context) (*dbus.Conn, error) {
	socket, err := sessionBusSocket(os.Getenv("DBUS_SESSION_BUS_ADDRESS"), os.Getenv("XDG_RUNTIME_DIR"))
	if err != nil {
		return nil, err
	}
	c, err := (&net.Dialer{}).DialContext(ctx, "unix", socket)
	if err != nil {
		return nil, ErrKeyMissing
	}
	bus, err := dbus.ConnectUnix(c.(*net.UnixConn), dbus.WithContext(ctx))
	if err != nil {
		c.Close()
		return nil, ErrKeyMissing
	}
	return bus, nil
}

func openSession(ctx context.Context, c *dbus.Conn) (dbus.ObjectPath, error) {
	var ignored dbus.Variant
	var path dbus.ObjectPath
	err := c.Object(service, "/org/freedesktop/secrets").CallWithContext(ctx, secretAPI+"Service.OpenSession", 0,
		"plain", dbus.MakeVariant("")).Store(&ignored, &path)
	return path, err
}

func keyAttributes(id string) map[string]string {
	return map[string]string{"application": "dev.beacon", "unattended-vault": id}
}

func saveKeyToSession(ctx context.Context, id string, key []byte) (bool, error) {
	if err := ctx.Err(); err != nil {
		return false, err
	}
	probeCtx, cancel := context.WithTimeout(ctx, 5*time.Second)
	defer cancel()
	stored, err := trySaveSessionKey(probeCtx, id, key)
	// A stopped caller is not evidence the bus is unavailable. Check the caller, not the
	// probe's own timeout. If the item was confirmed, finish publishing its reference.
	if ctxErr := ctx.Err(); !stored && ctxErr != nil {
		return false, ctxErr
	}
	return stored, err
}

func trySaveSessionKey(ctx context.Context, id string, key []byte) (bool, error) {
	c, err := sessionBus(ctx)
	if err != nil {
		return false, nil // no available session bus at setup
	}
	defer c.Close()
	session, err := openSession(ctx, c)
	if err != nil {
		var busErr dbus.Error
		if errors.As(err, &busErr) && (busErr.Name == "org.freedesktop.DBus.Error.ServiceUnknown" ||
			busErr.Name == "org.freedesktop.DBus.Error.NameHasNoOwner") {
			return false, nil
		}
		return false, ErrLocked
	}
	var collection dbus.ObjectPath
	err = c.Object(service, "/org/freedesktop/secrets").CallWithContext(ctx, secretAPI+"Service.ReadAlias", 0, "default").Store(&collection)
	if err != nil || collection == "/" || !collection.IsValid() {
		return false, ErrLocked
	}
	var locked dbus.Variant
	err = c.Object(service, collection).CallWithContext(ctx, "org.freedesktop.DBus.Properties.Get", 0,
		secretAPI+"Collection", "Locked").Store(&locked)
	if err != nil || locked.Value() != false {
		return false, ErrLocked
	}
	props := map[string]dbus.Variant{
		secretAPI + "Item.Label":      dbus.MakeVariant("Beacon unattended vault key"),
		secretAPI + "Item.Attributes": dbus.MakeVariant(keyAttributes(id)),
	}
	var item, prompt dbus.ObjectPath
	err = c.Object(service, collection).CallWithContext(ctx, secretAPI+"Collection.CreateItem", 0, props,
		itemSecret{session, []byte{}, key, "application/xml"}, false).Store(&item, &prompt)
	if err != nil || prompt != "/" || !item.IsValid() || item == "/" {
		return false, ErrLocked // do not launch an unlock dialog or silently switch to a file
	}
	return true, nil
}

func loadSessionKey(id string) ([]byte, error) {
	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	c, err := sessionBus(ctx)
	if err != nil {
		return nil, ErrKeyMissing
	}
	defer c.Close()
	s := c.Object(service, "/org/freedesktop/secrets")
	var ready, locked []dbus.ObjectPath
	if err := s.CallWithContext(ctx, secretAPI+"Service.SearchItems", 0, keyAttributes(id)).Store(&ready, &locked); err != nil {
		return nil, ErrKeyMissing
	}
	if len(ready)+len(locked) > 1 {
		return nil, ErrAmbiguous
	}
	if len(locked) != 0 {
		return nil, ErrLocked
	}
	if len(ready) == 0 {
		return nil, ErrKeyMissing
	}
	session, err := openSession(ctx, c)
	if err != nil {
		return nil, ErrLocked
	}
	var key itemSecret
	err = c.Object(service, ready[0]).CallWithContext(ctx, secretAPI+"Item.GetSecret", 0, session).Store(&key)
	if err != nil || key.Session != session || len(key.Value) == 0 || len(key.Value) > 4096 {
		clear(key.Value)
		return nil, ErrUnreadable
	}
	return key.Value, nil
}

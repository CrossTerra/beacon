package attention

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"strings"
	"time"
	"unicode/utf8"

	"github.com/CrossTerra/beacon/internal/buildinfo"
	"github.com/CrossTerra/beacon/internal/keychain"
)

const maxResponse = 2 << 20

var (
	errNotFound     = fmt.Errorf("%w: record not found", ErrUnavailable)
	errUnauthorized = fmt.Errorf("%w: read not authorized", ErrUnavailable)
)

// Only fixed read paths, locally encoded pins and validated IDs reach here. In particular, neither
// a link nor a cursor from a reply can become a request target. Never wrap net/http or JSON errors:
// their text can contain response or request data.
func (c *Client) request(ctx context.Context, key keychain.Secret, method, path string, query url.Values, body []byte) (object, error) {
	endpoint := c.binding.Origin + path
	if len(query) != 0 {
		endpoint += "?" + query.Encode()
	}
	var payload io.Reader
	if body != nil {
		payload = bytes.NewReader(body)
	}
	r, err := http.NewRequestWithContext(ctx, method, endpoint, payload)
	if err != nil {
		return nil, ErrUnavailable
	}
	r.Header.Set("Accept", "application/json")
	r.Header.Set("User-Agent", buildinfo.UserAgent(buildinfo.Reader))
	r.Header.Set("Cache-Control", "no-cache, no-store")
	if body != nil {
		r.Header.Set("Content-Type", "application/json")
	}
	key.Authorize(r.Header)
	res, err := c.http.Do(r)
	if err != nil {
		return nil, ErrUnavailable
	}
	defer res.Body.Close()
	switch res.StatusCode {
	case http.StatusOK:
	case http.StatusNotFound:
		return nil, errNotFound
	case http.StatusUnauthorized, http.StatusForbidden:
		return nil, errUnauthorized
	default:
		return nil, ErrUnavailable
	}
	for _, age := range res.Header.Values("Age") {
		if age != "0" {
			return nil, ErrStale
		}
	}
	media, _, err := mime.ParseMediaType(res.Header.Get("Content-Type"))
	if err != nil || media != "application/json" {
		return nil, ErrMalformed
	}
	b, err := io.ReadAll(io.LimitReader(res.Body, maxResponse+1))
	defer clear(b)
	if err != nil || len(b) > maxResponse {
		return nil, ErrIncomplete
	}
	var reply object
	if !utf8.Valid(b) || json.Unmarshal(b, &reply) != nil {
		return nil, ErrMalformed
	}
	return reply, nil
}

// Decode only the fields used by the reader. Exact-name lookup avoids encoding/json's struct field
// case folding, and projected objects reject duplicate keys rather than silently taking the last.
type object map[string]json.RawMessage

func (o *object) UnmarshalJSON(b []byte) error {
	d := json.NewDecoder(bytes.NewReader(b))
	if t, err := d.Token(); err != nil || t != json.Delim('{') {
		return ErrMalformed
	}
	m := make(object)
	for d.More() {
		t, err := d.Token()
		name, ok := t.(string)
		if err != nil || !ok || m[name] != nil {
			return ErrMalformed
		}
		var value json.RawMessage
		if d.Decode(&value) != nil {
			return ErrMalformed
		}
		m[name] = value
	}
	*o = m // json.Unmarshal checked the complete JSON syntax before calling this method.
	return nil
}

func field[T any](o object, name string) T {
	var value T
	if json.Unmarshal(o[name], &value) != nil {
		var zero T
		return zero
	}
	return value
}

func (o object) null(name string) bool { return bytes.Equal(o[name], []byte("null")) }

func isFalse(o object, name string) bool {
	v := field[*bool](o, name)
	return v != nil && !*v
}

func instant(o object, name string) time.Time { return field[time.Time](o, name).UTC() }

func validSubject(s string) bool {
	return len(s) > 0 && len(s) <= 200 && !strings.ContainsFunc(s, func(r rune) bool { return r < ' ' || r > '~' })
}

func firstPage(reply object) ([]object, int, error) {
	rows, total := field[[]object](reply, "data"), field[*int](reply, "total")
	if rows == nil || len(rows) > pageLimit || total == nil || *total < 0 {
		return nil, 0, ErrMalformed
	}
	if !reply.null("next_cursor") {
		if field[string](reply, "next_cursor") != "" {
			return nil, 0, ErrIncomplete
		}
		return nil, 0, ErrMalformed
	}
	return rows, *total, nil
}

package egress

import (
	"bytes"
	"context"
	"errors"
	"io"
	"net/http"
)

type requestCheckKey struct{}

// WithRequestCheck adds a caller's check to guarded requests in this context.
// The guard still checks the destination first. The check receives a detached
// copy and can reject, but cannot edit, the request that goes over the wire.
func WithRequestCheck(ctx context.Context, check func(*http.Request) error) context.Context {
	return context.WithValue(ctx, requestCheckKey{}, check)
}

func checkGuardedRequest(req *http.Request, check func(*http.Request) error) (*http.Request, error) {
	snapshot := req.Clone(req.Context())
	snapshot.GetBody = nil
	if req.Body == nil || req.Body == http.NoBody {
		return req, check(snapshot)
	}
	const limit = 16 << 20
	data, err := io.ReadAll(io.LimitReader(req.Body, limit+1))
	req.Body.Close()
	if err != nil || len(data) > limit {
		clear(data)
		return nil, errors.New("egress: could not inspect request body")
	}
	checked := bytes.Clone(data)
	defer clear(checked)
	snapshot.Body = io.NopCloser(bytes.NewReader(checked))
	if err := check(snapshot); err != nil {
		clear(data)
		return nil, err
	}
	forward := req.Clone(req.Context())
	forward.Body = io.NopCloser(bytes.NewReader(data))
	return forward, nil
}

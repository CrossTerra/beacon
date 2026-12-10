package actionexec

import (
	"context"
	"net/http"
	"net/url"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/prgates"
)

// PRStatus uses the existing GitHub action read slot and client, never a write
// credential. Its separate quota cannot consume preflight, dispatch or recovery reads.
func (p *Providers) PRStatus() func(context.Context, prgates.Target) (prgates.Result, error) {
	if p == nil || p.github == nil || p.githubSetupOnly {
		return nil
	}
	h := p.github
	return func(ctx context.Context, target prgates.Target) (prgates.Result, error) {
		if !target.Valid() {
			return prgates.Result{}, refusal("invalid")
		}
		read, release, err := h.readCredential(approval.WithBoundedCredentialWait(ctx), p.prStatus, true)
		if err != nil {
			return prgates.Result{}, err
		}
		defer release()
		ctx, cancel := providerReadContext(ctx)
		defer cancel()
		a := githubAPI{h.provider, read, p.prStatus}
		if _, err := h.identify(ctx, a); err != nil {
			return prgates.Result{}, err
		}
		return prgates.Evaluate(ctx, func(ctx context.Context, method, path string, query url.Values, body any) (int, http.Header, []byte, error) {
			ans, err := h.call(ctx, read, p.prStatus, method, path, query, body)
			return ans.status, ans.header, ans.body, err
		}, target), nil
	}
}

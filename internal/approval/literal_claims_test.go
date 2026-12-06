package approval

import (
	"strings"
	"testing"
	"time"
)

// These expected hashes were calculated independently, not from the generated
// fixtures or the production canonical encoder. The update flag cannot rewrite them.
func TestProtocolLiteralClaims(t *testing.T) {
	assertHash := func(name, got, want string) {
		t.Helper()
		if got != "sha256:"+want {
			t.Errorf("%s: got %s, want sha256:%s", name, got, want)
		}
	}
	const salt = "abcdef0123456789abcdef0123456789"
	p := Proposal{Request: Request{Type: Run, Params: Object{"checkout": "beacon", "model": "fixture/model", "prompt": "Inspect the fixture."}},
		ID: "apr_01m7x0pcc0e8sb4chj68s34chj", Salt: salt, Status: "pending"}
	frozen, err := Freeze(p, Binding{Account: "macos:user:fixture", Destination: Object{"branch": "main", "checkout_id": "fixture"}}, "")
	must(t, err)
	assertHash("params", frozen.ParamsHash, "7acfdcb8484da1cf0200b218edc8e32ead3ec02da10396c461ccb31704429aa3")
	assertHash("approved", frozen.Hash, "3fdf94d7ca53bdb00f27ceef9a5c4651a6bd40e651502da373e0fcffcd88a4f8")

	window := windowOpening{WindowGrant: WindowGrant{Scope: "all", NotAfter: "2026-11-20T23:01:00.000Z"}, Salt: salt}
	hash, err := digest(window.statement("jrn_01m6a6ft00e81840g2081040g2", playbookPerson))
	must(t, err)
	assertHash("window", hash, "d199bca88766c6655943757d590bfc3c065a4c20080586071688c66ed119fcd9")
	hash, err = digest(restoreBinding(PlaybookOrg, nil, playbookFirst))
	must(t, err)
	assertHash("restore", hash, "9d734981fb9cdbb88ad5f244341b21438cc4cdb296bf038ae28ab4b68add88bf")
	owners := PlaybookOwnerList{Base: playbookFirst, Owners: []string{playbookPerson}}
	change, err := owners.Change(PlaybookOrg, "add", "act_01m0000000e008000000000004")
	must(t, err)
	assertHash("owners", change.Hash, "7f14e1cd37a0b827dfc1fba2c6cc9969b0c7ac80639abe6b5b27419408a178ac")

	manifest, err := releaseManifestStatement([]playbookVersionRef{{playbookFirst, 2, "sha256:" + strings.Repeat("a", 64)}})
	must(t, err)
	assertHash("manifest", text(hashOutput(t, manifest), "hash"), "06553928a1688e7d17ccab9c7c34cf8f64e635c22150348d433364bc8442c5b9")

	assertion := claimAssertion([]byte{0, 0xfe, 1}, iso(t, "2026-01-02T01:02:03.987654-08:00"))
	if assertion["credential_sha256"] != "2f193e0f656531749c2bb0180a3cfd4ef8d10e9106c83efa52b072342f7968a2" ||
		assertion["at"] != "2026-01-02T09:02:03.987Z" || ClaimReviewLifetime != 120*time.Second {
		t.Fatalf("claim envelope differs from the literal: %v", assertion)
	}
}

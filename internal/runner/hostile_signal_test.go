package runner

import (
	"bytes"
	"slices"
	"testing"

	"github.com/CrossTerra/beacon/internal/outbox"
)

func TestHostileSignalRestrictions(t *testing.T) {
	for _, tc := range []struct {
		name                string
		reported, confirmed []string
		withheld            PersonalWithheld
	}{
		{"Dropped", nil, []string{"gmail:"}, PersonalWithheld{Unrestricted: 1}},
		{"AddedWithoutConsent", []string{"gmail:*"}, nil, PersonalWithheld{Unconfirmed: 1}},
		{"AddedShadowsConsent", []string{"gmail:*", "gmail:winton:*"}, []string{"gmail:"}, PersonalWithheld{Unrestricted: 1}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t)
			f.src.items[0].Fields["body"] = "unlisted-body-fixture"
			r, closeOutbox := f.runner(true, nil)
			defer closeOutbox()
			f.server.Leases, r.Lease.API = true, f.client
			r.Restrictions, r.PersonalRestrictions = f.client, f.confirmStems(tc.confirmed...)
			f.server.Restrict(tc.reported...)
			const key, subject = "gmail:t1:starred:m1", "gmail:winton:thread:t1"
			if err := r.Outbox.Append(outbox.Event, key, subject, "fixture", personalBody()); err != nil {
				t.Fatal(err)
			}
			report, err := r.Run(t.Context())
			if err != nil || report.WithheldPending != tc.withheld {
				t.Fatalf("restriction check: withheld=%+v, err=%v", report.WithheldPending, err)
			}
			pending, ok := r.Outbox.Get(key)
			if !ok || pending.State != outbox.Pending {
				t.Fatal("personal event did not stay pending")
			}
			public := f.src.items[0].Key
			writes, reads := 0, 0
			for _, req := range f.server.Requests() {
				switch {
				case req.Method == "GET" && req.Path == "/api/restrictions" && len(req.Body) == 0:
					reads++
				case req.Method == "POST" && req.Path == "/api/events" && req.Key == public:
					writes++
					if !bytes.Contains(req.Body, []byte("SECRET-TITLE-1")) || bytes.Contains(req.Body, []byte("unlisted-body-fixture")) {
						t.Error("public item did not stay within the local projection")
					}
				case req.Method == "POST" && req.Path == "/api/leases":
					// The send lease is separate from item data.
				default:
					t.Errorf("unexpected collector egress: %s %s (%s)", req.Method, req.Path, req.Key)
				}
			}
			if reads < 2 || writes != 1 {
				t.Fatalf("fixture did not reach the send gate: %d reads, %d public writes", reads, writes)
			}
			confirmed, err := r.PersonalRestrictions.Confirmed()
			if err != nil || !slices.Equal(confirmed, tc.confirmed) {
				t.Fatal("reported restrictions changed local consent")
			}
		})
	}
}

package attention

import (
	"encoding/json"
	"errors"
	"maps"
	"net/http"
	"net/url"
	"reflect"
	"slices"
	"strconv"
	"strings"
	"testing"
	"time"
)

const (
	fixtureCode         = "forge_work"
	fixtureJira         = "tracked_issues"
	coverageEvent       = "evt_01m6a6ft00e40r2081040g208b"
	secondCoverageEvent = "evt_01m6a6ft00e40r2081040g208c"
	fixtureRun          = "0123456789abcdef:heartbeat"
)

func jiraThread() WorkThread {
	return WorkThread{ID: "thr_01m6a6ft00e40r2081040g2089", Number: (1 << 53) - 1,
		Subject: "jira:FIX-1", Label: "Selected issue", Source: fixtureJira}
}

func quietScript(b Binding) []exchange {
	steps := script(b)
	queue := identityReads + len(b.Threads)
	for _, s := range steps[queue : queue+2] {
		s.answer["data"], s.answer["total"] = []doc{}, 0
	}
	return steps
}

func withCoverage(work []exchange, reports ...exchange) []exchange {
	return slices.Concat(work[:identityReads], reports, work[identityReads:])
}

func missingCoverage(name string) exchange {
	subject := "beacon:coverage:fixture:" + name
	return exchange{path: "/api/state?subject=" + url.QueryEscape(subject), answer: doc{"subject": subject, "state": nil}}
}

func healthyCoverage(source, id string) []exchange {
	observed := time.Now().UTC().Truncate(time.Millisecond).Add(-time.Minute)
	return coverageScript(source, id, observed, observed)
}

// Match Signal's read shapes: /api/state doesn't carry the event type or run, and the lease holder
// is an embedded actor. These selectors are independent of the client code that constructs them.
func coverageScript(source, id string, observed, renewed time.Time) []exchange {
	subject, name := "beacon:coverage:fixture:"+source, "beacon:heartbeat:fixture:"+source
	version := strconv.FormatInt(observed.UnixMilli(), 10)
	actor := doc{"id": fixtureCollector, "type": "integration", "name": private}
	fields := doc{
		"status": "ok", "every_seconds": 60, "last_success": observed,
		"last_failure": observed.Add(-time.Hour), "reason": private, // A prior failure can have recovered.
		"cut": false, "history_expired": false, "paused": false, "rate_limited": false,
	}
	return []exchange{
		{path: "/api/state?subject=" + url.QueryEscape(subject), answer: doc{
			"subject": subject, "thread_id": "thr_01m6a6ft00e40r2081040g208d", "refresh_requested": nil,
			"state": doc{"event_id": id, "actor": actor, "by": nil, "fields": fields, "observed_at": observed,
				"version": version, "recorded_at": renewed, "sealed": false},
		}},
		{path: "/api/events/" + id + "?text=false", answer: doc{
			"id": id, "actor": actor, "by": nil, "subject": subject, "type": "beacon.coverage", "key": subject + ":" + version,
			"occurred_at": observed, "sealed": nil, "metadata": doc{"run": fixtureRun, "unused": private},
			"state": doc{"fields": fields, "observed_at": observed, "version": version}, "title": private,
		}},
		{path: "/api/leases?name=" + url.QueryEscape(name), answer: doc{
			"name": name, "holder": actor, "run": fixtureRun, "held": true,
			"acquired_at": renewed, "renewed_at": renewed, "expires_at": renewed.Add(6 * time.Minute),
		}},
	}
}

func assertPrivateProjection(t *testing.T, got Snapshot) {
	t.Helper()
	raw, err := json.Marshal(got)
	if err != nil {
		t.Fatal("could not encode projection")
	}
	for _, excluded := range []string{private, fixtureKey, "https:", fixtureCollector, coverageEvent, secondCoverageEvent,
		fixtureRun, "beacon:coverage:", "beacon:heartbeat:", "last_success", "last_failure", "expires_at"} {
		if strings.Contains(string(raw), excluded) {
			t.Fatal("projection included untrusted fixture data or raw coverage")
		}
	}
}

func TestCoverageForQuietAndNonemptyJiraSelections(t *testing.T) {
	state := func(s []exchange) doc { return s[0].answer["state"].(doc) }
	fields := func(s []exchange) doc { return state(s)["fields"].(doc) }
	for _, tc := range []struct {
		name  string
		want  CoverageStatus
		reads int
		edit  func([]exchange, time.Time)
	}{
		{"last observed healthy", CoverageLastObservedOK, 3, nil},
		{"no coverage record", CoverageMissing, 1, func(s []exchange, _ time.Time) { s[0].status = 404 }},
		{"heartbeat alone", CoverageMissing, 1, func(s []exchange, _ time.Time) { s[0].answer["state"] = nil }},
		{"no heartbeat", CoverageMissing, 3, func(s []exchange, _ time.Time) { s[2].status = 404 }},
		{"expired heartbeat", CoverageStale, 3, func(s []exchange, now time.Time) {
			beat := s[2].answer
			beat["acquired_at"], beat["renewed_at"], beat["expires_at"] = now.Add(-7*time.Minute), now.Add(-7*time.Minute), now.Add(-time.Minute)
			// Even held=true cannot override expiry at the reader.
		}},
		{"not held", CoverageStale, 3, func(s []exchange, _ time.Time) { s[2].answer["held"] = false }},
		{"old healthy report despite fresh heartbeat", CoverageStale, 1, func(s []exchange, now time.Time) {
			copy(s, coverageScript(fixtureJira, coverageEvent, now.Add(-7*time.Minute), now.Add(-30*time.Second)))
		}},
		{"future renewal", CoverageStale, 3, func(s []exchange, now time.Time) {
			beat := s[2].answer
			beat["renewed_at"], beat["expires_at"] = now.Add(time.Minute), now.Add(7*time.Minute)
		}},
		{"limited status", CoverageLimited, 1, func(s []exchange, _ time.Time) { fields(s)["status"] = "limited" }},
		{"cut despite ok", CoverageLimited, 1, func(s []exchange, _ time.Time) { fields(s)["cut"] = true }},
		{"history expired", CoverageLimited, 1, func(s []exchange, _ time.Time) { fields(s)["history_expired"] = true }},
		{"paused", CoverageLimited, 1, func(s []exchange, _ time.Time) { fields(s)["paused"] = true }},
		{"rate limited", CoverageLimited, 1, func(s []exchange, _ time.Time) { fields(s)["rate_limited"] = true }},
		{"failing status", CoverageFailing, 1, func(s []exchange, _ time.Time) { fields(s)["status"] = "failing" }},
		{"failed since last success", CoverageFailing, 1, func(s []exchange, _ time.Time) {
			fields(s)["failures"] = 1
		}},
		{"other coverage subject", CoverageMismatched, 1, func(s []exchange, _ time.Time) {
			s[0].answer["subject"] = "beacon:coverage:someone_else:tracked_issues"
		}},
		{"other snapshot writer", CoverageMismatched, 1, func(s []exchange, _ time.Time) {
			state(s)["actor"] = doc{"id": otherHuman, "type": "integration"}
		}},
		{"relayed snapshot", CoverageMismatched, 1, func(s []exchange, _ time.Time) {
			state(s)["by"] = doc{"actor": doc{"id": fixtureHuman, "type": "human"}}
		}},
		{"not a Beacon event", CoverageMismatched, 2, func(s []exchange, _ time.Time) { s[1].answer["type"] = "state.corrected" }},
		{"inconsistent fields", CoverageMismatched, 2, func(s []exchange, _ time.Time) {
			s[1].answer["state"].(doc)["fields"] = doc{"status": "limited"}
		}},
		{"different heartbeat name", CoverageMismatched, 3, func(s []exchange, _ time.Time) {
			s[2].answer["name"] = "beacon:heartbeat:fixture:jira"
		}},
		{"different heartbeat holder", CoverageMismatched, 3, func(s []exchange, _ time.Time) {
			s[2].answer["holder"] = doc{"id": otherHuman, "type": "integration"}
		}},
		{"different collector instance", CoverageMismatched, 3, func(s []exchange, _ time.Time) {
			s[2].answer["run"] = "fedcba9876543210:heartbeat"
		}},
		{"missing coverage flag", CoverageInvalid, 1, func(s []exchange, _ time.Time) { delete(fields(s), "cut") }},
		{"invalid source interval", CoverageInvalid, 1, func(s []exchange, _ time.Time) { fields(s)["every_seconds"] = int64(1 << 62) }},
		{"untrusted event reference", CoverageInvalid, 1, func(s []exchange, _ time.Time) {
			state(s)["event_id"] = "https://untrusted.test/" + fixtureKey
		}},
		{"cached state", CoverageStale, 1, func(s []exchange, _ time.Time) { s[0].add = http.Header{"Age": {"25"}} }},
		{"coverage server error", CoverageUnavailable, 1, func(s []exchange, _ time.Time) { s[0].status = 503 }},
		{"coverage transport error", CoverageUnavailable, 2, func(s []exchange, _ time.Time) { s[1].err = errors.New(private) }},
		{"heartbeat redirect", CoverageUnavailable, 3, func(s []exchange, _ time.Time) {
			s[2].status, s[2].add = 302, http.Header{"Location": {"https://untrusted.test/" + fixtureKey}}
		}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			for _, selection := range []string{"quiet", "nonempty"} {
				t.Run(selection, func(t *testing.T) {
					b := fixtureBinding()
					pin := jiraThread()
					b.Threads[0] = pin
					steps := script(b)
					if selection == "quiet" {
						steps = quietScript(b)
					}
					now := time.Now().UTC().Truncate(time.Millisecond)
					reports := coverageScript(pin.Source, coverageEvent, now.Add(-time.Minute), now.Add(-time.Minute))
					if tc.edit != nil {
						tc.edit(reports, now)
					}
					c, key := withFixture(t, b, withCoverage(steps, reports[:tc.reads]...))
					got, err := c.Read(t.Context(), key)
					want := []SourceCoverage{{Source: pin.Source, Status: tc.want}}
					if err != nil || !got.SignalComplete || got.ReadAt.IsZero() || got.Complete ||
						!reflect.DeepEqual(got.Coverage, want) {
						t.Fatalf("wanted signal_complete with coverage %v, got complete=%v signal_complete=%v coverage=%v err=%v",
							want, got.Complete, got.SignalComplete, got.Coverage, err)
					}
					if selection == "quiet" {
						if len(got.Items) != 0 {
							t.Fatal("invented work for a quiet selection")
						}
					} else if len(got.Items) != 1 || got.Items[0].ThreadID != pin.ID || got.Items[0].Label != pin.Label ||
						len(got.Items[0].Evidence) != 2 || got.Items[0].Evidence[1].EventID != fixtureAsk {
						t.Fatal("did not keep verified Signal evidence (including the old open ask)")
					}
					assertPrivateProjection(t, got)
				})
			}
		})
	}
}

func TestCoverageChecksEverySelectedSourceOnlyOnce(t *testing.T) {
	b := fixtureBinding()
	b.Threads = append(b.Threads, jiraThread(), WorkThread{ID: "thr_01m6a6ft00e40r2081040g208e", Number: 43,
		Subject: "jira:FIX-2", Label: "Another selected issue", Source: fixtureJira})
	reports := append([]exchange{missingCoverage(fixtureCode)}, healthyCoverage(fixtureJira, secondCoverageEvent)...)
	c, key := withFixture(t, b, withCoverage(quietScript(b), reports...))
	got, err := c.Read(t.Context(), key)
	want := []SourceCoverage{{Source: fixtureCode, Status: CoverageMissing}, {Source: fixtureJira, Status: CoverageLastObservedOK}}
	if err != nil || got.Complete || !got.SignalComplete || len(got.Items) != 0 || !reflect.DeepEqual(got.Coverage, want) {
		t.Fatalf("expected only selected sources, with one missing and one last observed healthy: %v, %v", got.Coverage, err)
	}
}

func TestAuthorizationRefusalOnAnyReadReleasesNoEvidence(t *testing.T) {
	b := fixtureBinding()
	b.Threads = append(b.Threads, jiraThread())
	reports := append(healthyCoverage(fixtureCode, coverageEvent), healthyCoverage(fixtureJira, secondCoverageEvent)...)
	steps := withCoverage(script(b), reports...)
	for _, status := range []int{http.StatusUnauthorized, http.StatusForbidden} {
		for i, step := range steps {
			t.Run(strconv.Itoa(status)+" read "+strconv.Itoa(i+1)+" "+step.path, func(t *testing.T) {
				refused := slices.Clone(steps[:i+1])
				refused[i].status, refused[i].raw = status, private+fixtureKey
				c, key := withFixture(t, b, refused)
				got, err := c.Read(t.Context(), key)
				assertFailure(t, got, err, ErrUnavailable)
			})
		}
	}
}

func TestSourcePinsDistinguishChannelReachFromItsAbsence(t *testing.T) {
	const chat = "chat_work" // Slack's configured source name need not be "slack".
	now := time.Now().UTC().Truncate(time.Millisecond)
	zero := doc{"channels_total": 0, "channels_read": 0, "channels_never": 0, "channels_waiting": 0, "channels_gaps": 0, "channels_behind": false}
	rotating := doc{"channels_total": 2, "channels_read": 1, "channels_never": 0, "channels_waiting": 0, "channels_gaps": 0,
		"channels_behind": false, "channels_oldest_read": now.Add(-10 * time.Minute)}
	unread, stale := maps.Clone(rotating), maps.Clone(rotating)
	unread["channels_never"], stale["channels_oldest_read"] = 1, now.Add(-31*time.Minute)
	for _, tc := range []struct {
		name, source string
		requirement  CoverageRequirement
		reach        doc
		want         CoverageStatus
	}{
		{"absent block for Slack", chat, RequireChannelReach, nil, CoverageInvalid},
		{"incomplete zero reach", chat, RequireChannelReach, doc{"channels_total": 0}, CoverageInvalid},
		{"reported zero reach", chat, RequireChannelReach, zero, CoverageLastObservedOK},
		{"rotating scan", chat, RequireChannelReach, rotating, CoverageLastObservedOK},
		{"never read channel", chat, RequireChannelReach, unread, CoverageLimited},
		{"stale watermark", chat, RequireChannelReach, stale, CoverageStale},
		{"no reach expected even with a Slack-like name", "slack", NoChannelReach, nil, CoverageLastObservedOK},
		{"unexpected reach", "slack", NoChannelReach, zero, CoverageInvalid},
	} {
		t.Run(tc.name, func(t *testing.T) {
			b := fixtureBinding()
			b.Threads[0].Source = tc.source
			if tc.requirement == RequireChannelReach {
				b.Threads[0].Subject = "slack:C01FIXTURE:2025-01-06"
			}
			b.Sources = map[string]CoverageRequirement{tc.source: tc.requirement}
			reports := coverageScript(tc.source, coverageEvent, now.Add(-time.Minute), now.Add(-time.Minute))
			maps.Copy(reports[0].answer["state"].(doc)["fields"].(doc), tc.reach)
			if tc.want != CoverageLastObservedOK {
				reports = reports[:1]
			}
			c, key := withFixture(t, b, withCoverage(quietScript(b), reports...))
			got, err := c.Read(t.Context(), key)
			want := []SourceCoverage{{Source: tc.source, Status: tc.want}}
			if err != nil || !got.SignalComplete || got.Complete || !reflect.DeepEqual(got.Coverage, want) {
				t.Fatalf("expected %v, got %v, %v", want, got.Coverage, err)
			}
		})
	}
}

func TestLaterReportCannotCertifyAnEarlierEmptyRead(t *testing.T) {
	b := fixtureBinding()
	empty, populated := quietScript(b), script(b)
	steps := slices.Concat(empty, populated)
	reports := healthyCoverage(fixtureCode, coverageEvent)
	workReads, coverageReads := 0, 0
	c, key := fixtureClient(t, b, func(r *http.Request) exchange {
		for i, s := range reports {
			if r.URL.RequestURI() != s.path {
				continue
			}
			coverageReads++
			if workReads < len(empty) {
				if i != 0 {
					t.Fatal("requested details for a report that wasn't visible yet")
				}
				return missingCoverage(fixtureCode)
			}
			return s
		}
		if workReads >= len(steps) {
			t.Fatal("unexpected work reread")
		}
		s := steps[workReads]
		workReads++
		// Just after the first read's final pin response, the pass makes new work visible,
		// then publishes its healthy coverage. A trailing coverage read would see the new report.
		if workReads == len(empty) {
			at := time.Now().UTC().Truncate(time.Millisecond)
			reports = coverageScript(fixtureCode, coverageEvent, at, at)
		}
		return s
	})
	got, err := c.Read(t.Context(), key)
	want := []SourceCoverage{{Source: fixtureCode, Status: CoverageMissing}}
	if err != nil || got.Complete || !got.SignalComplete || len(got.Items) != 0 || !reflect.DeepEqual(got.Coverage, want) ||
		workReads != len(empty) || coverageReads != 1 {
		t.Fatalf("expected the earlier empty read to stay partial with missing coverage: coverage=%v complete=%v err=%v",
			got.Coverage, got.Complete, err)
	}
	got, err = c.Read(t.Context(), key)
	want[0].Status = CoverageLastObservedOK
	if err != nil || got.Complete || !got.SignalComplete || len(got.Items) != 1 || !reflect.DeepEqual(got.Coverage, want) ||
		workReads != len(steps) || coverageReads != 1+len(reports) {
		t.Fatalf("next read should see both the new work and report without an all-clear: coverage=%v complete=%v err=%v", got.Coverage, got.Complete, err)
	}
}

package approval

import (
	"bytes"
	"encoding/json"
	"reflect"
	"strings"
	"testing"
	"time"
	"unicode/utf8"
)

func TestMergeDisplayIsAdditiveAndExcludedFromHashesAndRecords(t *testing.T) {
	dir := scratch(t)
	j := open(t, dir, t0)
	old := put(t, j, mergeRequest())
	label := MergeDisplay{Title: "unique-display-title", Author: "dependabot[bot]"}
	p, err := j.AddMerge(mergeRequest(), PeerLabel{}, t0, label)
	must(t, err)
	plain := p
	plain.MergeLabel = nil
	bound := freeze(t, p, "")
	want := freeze(t, plain, "")
	if !reflect.DeepEqual(bound, want) {
		t.Fatal("display data changed the frozen approval")
	}
	hash, err := paramsDigest(plain.Type, plain.Params, plain.Salt)
	must(t, err)
	if hash != p.ParamsHash {
		t.Fatal("display data changed the parameter hash")
	}
	e := j.queue[len(j.queue)-1]
	who := SignalIdentity{Person: "act_01m6a6ft00e81840g2081040g3", Handle: "fixture"}
	withLabel, err := record(j.ID(), e, j.states[p.ID], who)
	must(t, err)
	copyState := *j.states[p.ID]
	copyState.MergeLabel = nil
	copyFrame := *e
	copyFrame.Proposal = &plain
	withoutLabel, err := record(j.ID(), &copyFrame, &copyState, who)
	must(t, err)
	if !bytes.Equal(withLabel, withoutLabel) {
		t.Fatal("display data changed the Signal record")
	}
	// V1 releases before this field used json.Unmarshal, which skips unknown fields.
	var previous struct{ Proposal struct{ Params Object } }
	b, err := json.Marshal(e)
	must(t, err)
	must(t, json.Unmarshal(b, &previous))
	if !bytes.Contains(b, []byte(`"merge_display"`)) || text(previous.Proposal.Params, "repo") != text(p.Params, "repo") {
		t.Fatal("the new frame does not preserve the previous parameter shape")
	}
	must(t, j.Close())
	j = open(t, dir, t0.Add(time.Second))
	feed, err := j.Incoming(t0.Add(time.Second))
	must(t, err)
	if feed.Items[1].Merge.Author != label.Author {
		t.Fatal("legacy journal bot author did not reach the feed")
	}
	for _, check := range []struct {
		id    string
		label *MergeDisplay
	}{{old.ID, nil}, {p.ID, &label}} {
		v, _, err := j.Get(check.id, t0.Add(time.Second))
		must(t, err)
		if !reflect.DeepEqual(v.MergeLabel, check.label) {
			t.Fatal("mixed old/new replay lost or invented a display label")
		}
	}
}

func TestSlackDraftCapsAndFlagsSpecialMentions(t *testing.T) {
	for _, mention := range []string{"<!here>", "<!channel>", "<!everyone>", "<!subteam^S123|@group>", "@here", "@channel", "@everyone"} {
		body := strings.Repeat("é", 650) + "\na\nb\nc\n" + mention
		got := projectDraft(Proposal{Request: Request{Type: Post, Params: Object{"text": body}}})
		if !got.special || utf8.RuneCountInString(got.excerpt) != 641 || strings.Contains(got.excerpt, mention) {
			t.Errorf("wrong warning or cap for %q", mention)
		}
	}
}

func TestReasonExcerptKeepsRedactionsWhole(t *testing.T) {
	for _, tc := range []struct{ input, mask string }{
		{"ghp_fixtureToken1234", "[credential omitted]"},
		{"https://docs.example.test/private", "[link: docs.example.test]"},
	} {
		for n := 1; n < len(tc.mask); n++ {
			prefix := strings.Repeat("ñ", 238-n)
			if got := reasonExcerpt(prefix + " " + tc.input + " tail"); got != prefix+"…" {
				t.Errorf("cut %d inside %s: got %q", n, tc.mask, got)
			}
		}
		prefix := strings.Repeat("ñ", 238-len(tc.mask))
		if got := reasonExcerpt(prefix + " " + tc.input + " tail"); got != prefix+" "+tc.mask+"…" {
			t.Errorf("cut at end of %s: got %q", tc.mask, got)
		}
	}
}

func TestReasonExcerptMasksMultilineSlackLinkBeforeCollapsing(t *testing.T) {
	if got := reasonExcerpt("Open <https://docs.example.test/private|incorrect\nlabel> instead."); got != "Open [link omitted] instead." {
		t.Errorf("multiline labelled link: got %q", got)
	}
}

func TestMergeDisplayCollapsesUnicodeWhitespaceAndChecksBotSuffix(t *testing.T) {
	in := "  Changes\u3000\u2003\u00a0\u2007\u202f\u1680\t\u202e\r\nChecks passed ✓ \u2029"
	for _, author := range []string{"dependabot[bot]", "octo-cat[bot]", "user", "x[Bot]", "name[bot][bot]", "bad--name[bot]", "[bot]", "name[other]"} {
		want := author
		if author != "dependabot[bot]" && author != "octo-cat[bot]" && author != "user" {
			want = ""
		}
		display := (MergeDisplay{Title: in, Author: author}).Clean()
		if display.Title != "Changes Checks passed ✓" || display.Author != want {
			t.Errorf("clean %q = %+v", author, display)
		}
	}
}

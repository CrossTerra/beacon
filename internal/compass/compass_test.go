package compass

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"github.com/CrossTerra/beacon/internal/source"
)

func slackItem(subject, kind, text string, more map[string]string) source.Item {
	fields := map[string]string{"channel": "C1", "channel_type": kind, "ts": "5.1", "body": text}
	for k, v := range more {
		fields[k] = v
	}
	return source.Item{Source: "slack", Subject: subject, Key: "slack:C1:5.1", Type: "channel_message", EventTitle: "Channel message",
		OccurredAt: time.Unix(5, 0), Fields: fields}
}

func one(t *testing.T, kind string, it source.Item) Event {
	t.Helper()
	events := Events(kind, []source.Item{it})
	if len(events) != 1 {
		t.Fatalf("got %d events", len(events))
	}
	return events[0]
}

func TestASlackMessageStaysTheSameHoweverItIsRead(t *testing.T) {
	first := one(t, "slack", slackItem("slack:C1:2026-11-08", "channel", "<@U1|dana> look", nil))
	replied := slackItem("slack:C1:5.1", "channel", "<@U1> look", map[string]string{"author_name": "Bob"})
	replied.Type, replied.EventTitle = "mentioned", "Mentioned"
	again := one(t, "slack", replied)
	if first.Key != again.Key || first.Type != again.Type || first.Subject != again.Subject || first.Body != again.Body {
		t.Fatalf("read once as %+v and again as %+v", first, again)
	}
	edited := one(t, "slack", slackItem("slack:C1:5.1", "channel", "never mind", nil))
	if edited.Key == first.Key || edited.Object != first.Object {
		t.Fatalf("an edit must be another version of the same object: %+v, %+v", first, edited)
	}
	deleted := slackItem("slack:C1:2026-11-08", "channel", "", nil)
	deleted.Key, deleted.Type = "slack:C1:5.1:deleted", "message_deleted"
	if gone := one(t, "slack", deleted); gone.Object != first.Object || gone.Subject != first.Subject || gone.Key == first.Key {
		t.Fatalf("a deletion must be about the same object: %+v", gone)
	}
}

func TestSlackSubjects(t *testing.T) {
	for _, c := range []struct {
		subject, kind, thread, want string
	}{
		{"slack:C1:2026-11-08", "channel", "", "slack:C1:5.1"},
		{"slack:C1:4.0", "channel", "4.0", "slack:C1:4.0"},
		{"slack:dm:winton:C1:2026-11-08", "private", "", "slack:dm:winton:C1:5.1"},
		{"slack:dm:winton:C1:2026-11-08", "im", "", "slack:dm:winton:C1:2026-11-08"},
	} {
		if got := one(t, "slack", slackItem(c.subject, c.kind, "x", map[string]string{"thread_ts": c.thread})).Subject; got != c.want {
			t.Errorf("%s in a %s: got %s, want %s", c.subject, c.kind, got, c.want)
		}
	}
}

func TestRestatementsAreNotEvents(t *testing.T) {
	merged := source.Item{Key: "k", Subject: "github:pr:a/b#1", Type: "merged", OccurredAt: time.Unix(5, 0)}
	snapshot := merged
	snapshot.Key, snapshot.Covers = "s", "k"
	if got := Events("github", []source.Item{merged, snapshot, source.Resolution("github", merged.Subject, "1", time.Unix(5, 0))}); len(got) != 1 || got[0].Key != "k" {
		t.Fatalf("got %+v", got)
	}
}

func TestPosition(t *testing.T) {
	want := Position{Cursor: []byte(`{"since":"x"}`), Synced: time.Date(2026, 11, 8, 12, 0, 0, 0, time.UTC)}
	got, err := ParsePosition(want.String())
	if err != nil || string(got.Cursor) != string(want.Cursor) || !got.Synced.Equal(want.Synced) {
		t.Fatalf("got %+v, %v", got, err)
	}
	if got, err := ParsePosition(""); err != nil || got.Cursor != nil {
		t.Fatalf("a new source: %+v, %v", got, err)
	}
	if _, err := ParsePosition("2026-11-08"); err == nil {
		t.Fatal("read a position that isn't Beacon's")
	}
}

func TestExecGivesTheProgramOnlyItsInput(t *testing.T) {
	path := filepath.Join(t.TempDir(), "compass")
	script := "#!/bin/sh\nif [ \"$1\" = fail ]; then echo 'compass: no room' >&2; exit 1; fi\necho \"$1 $HOME [$BEACON_TEST_SECRET]\"; cat\n"
	if err := os.WriteFile(path, []byte(script), 0o700); err != nil {
		t.Fatal(err)
	}
	t.Setenv("HOME", "/home/dana")
	t.Setenv("BEACON_TEST_SECRET", "leaked")
	out, err := Exec(context.Background(), path, []byte("text"), "ingest")
	if err != nil || string(out) != "ingest /home/dana []\ntext" {
		t.Fatalf("got %q, %v", out, err)
	}
	if _, err := Exec(context.Background(), path, nil, "fail"); err == nil || err.Error() != "compass refused it: no room" {
		t.Fatalf("got %v", err)
	}
	if _, err := Exec(context.Background(), path+"-missing", nil); err == nil || !strings.Contains(err.Error(), "couldn't be run") {
		t.Fatalf("got %v", err)
	}
	if _, err := (Client{Path: path}).Ingest(context.Background(), Batch{}); err == nil || !strings.Contains(err.Error(), "can't read") {
		t.Fatalf("got %v", err)
	}
}

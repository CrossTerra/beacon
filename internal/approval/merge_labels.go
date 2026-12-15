package approval

import (
	"encoding/json"
	"io"
	"maps"
	"os"
	"path/filepath"
	"slices"
	"sync/atomic"
	"time"
)

const (
	mergeLabelsFile         = "merge-labels.json"
	maxMergeLabels          = 1000
	maxLabelBytes           = 2 << 20
	MergeLabelVaultsPerHour = 12
	MergeLabelReadsPerHour  = 30
)

type MergeLabelState string

const (
	MergeLabelReady    MergeLabelState = "ready"
	MergeLabelFailed   MergeLabelState = "failed"
	MergeLabelPaused   MergeLabelState = "paused"
	MergeLabelUnlisted MergeLabelState = "repository_not_listed"
	MergeLabelMoved    MergeLabelState = "head_moved"
)

type MergeLabelCode string

const (
	MergeLabelVault MergeLabelCode = "credential_unavailable"
	MergeLabelRead  MergeLabelCode = "unavailable"
	MergeLabelEmpty MergeLabelCode = "empty_title"
)

type MergeLabel struct {
	MergeDisplay
	Head        string          `json:"head"`
	State       MergeLabelState `json:"state"`
	Failure     MergeLabelCode  `json:"failure,omitempty"`
	Attempts    int             `json:"attempts,omitempty"`
	NextAttempt time.Time       `json:"next_attempt,omitzero"`
}

func (l *MergeLabel) clean() bool {
	if !paramsSchemas[Merge]["head"].matches(l.Head) || l.Attempts < 0 || l.Attempts > 4 {
		return false
	}
	if l.State == MergeLabelReady {
		l.MergeDisplay = l.MergeDisplay.Clean()
		return l.Title != "" && l.Failure == "" && l.NextAttempt.IsZero()
	}
	l.MergeDisplay = MergeDisplay{}
	switch l.State {
	case MergeLabelUnlisted, MergeLabelMoved:
		return l.Failure == "" && l.NextAttempt.IsZero()
	case MergeLabelFailed, MergeLabelPaused:
		if l.Attempts == 0 {
			return l.State == MergeLabelPaused && l.Failure == "" && !l.NextAttempt.IsZero()
		}
		switch l.Failure {
		case MergeLabelVault, MergeLabelRead, MergeLabelEmpty:
			return l.NextAttempt.IsZero() == (l.Attempts == 4) && (l.State != MergeLabelPaused || l.Attempts < 4)
		}
	}
	return false
}

// MergeLabelSnapshot is display data and background-worker bookkeeping only.
// It is immutable once published.
type MergeLabelSnapshot struct {
	Entries       map[string]MergeLabel `json:"entries"`
	QuotaPauseEnd time.Time             `json:"quota_pause_end,omitzero"`
	VaultOpens    []time.Time           `json:"vault_opens,omitempty"`
	GitHubReads   []time.Time           `json:"github_reads,omitempty"`
}

// MergeLabels has one writer (the label worker). Review readers take an immutable
// snapshot and never wait on disk or on the worker. No journal operation reads it.
type MergeLabels struct {
	journal *Journal
	path    string
	blocked bool // unreadable existing bookkeeping must not reset the worker's budgets
	visible atomic.Pointer[MergeLabelSnapshot]
}

// OpenMergeLabels opens the optional sidecar independently of journal replay.
// An invalid or unreadable file shows no labels and blocks new background reads.
func (j *Journal) OpenMergeLabels() *MergeLabels {
	s := &MergeLabels{journal: j, path: filepath.Join(j.dir, mergeLabelsFile)}
	f, err := OpenPrivate(s.path, os.O_RDONLY)
	if err != nil {
		s.blocked = !os.IsNotExist(err)
		return s
	}
	s.blocked = true
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, maxLabelBytes+1))
	if err != nil || len(b) > maxLabelBytes {
		return s
	}
	var data MergeLabelSnapshot
	if json.Unmarshal(b, &data) != nil || data.Entries == nil || len(data.Entries) > maxMergeLabels ||
		!validLabelCharges(data.VaultOpens, MergeLabelVaultsPerHour) || !validLabelCharges(data.GitHubReads, MergeLabelReadsPerHour) {
		return s
	}
	for id, label := range data.Entries {
		if !label.clean() {
			return s
		}
		data.Entries[id] = label
	}
	s.prune(data.Entries, time.Time{})
	s.visible.Store(&data)
	s.blocked = false
	return s
}

func validLabelCharges(charges []time.Time, limit int) bool {
	return len(charges) <= limit && !slices.ContainsFunc(charges, time.Time.IsZero)
}

func (s *MergeLabels) Snapshot() MergeLabelSnapshot {
	if s != nil {
		if p := s.visible.Load(); p != nil {
			return *p
		}
	}
	return MergeLabelSnapshot{}
}

// Save prunes the worker's working set and replaces the private file. Even if
// persistence fails, the caller retains the attempt counts and retry schedule;
// the homepage has no sidecar labels in that case. The worker must not start
// metered I/O unless the charge has been durably saved.
func (s *MergeLabels) Save(data *MergeLabelSnapshot, at time.Time) bool {
	if s.blocked {
		return false
	}
	for id, label := range data.Entries {
		if !label.clean() {
			delete(data.Entries, id)
		} else {
			data.Entries[id] = label
		}
	}
	s.prune(data.Entries, at)
	b, err := json.Marshal(data)
	if err != nil || WritePrivate(s.path, b) != nil {
		s.visible.Store(nil)
		return false
	}
	out := *data
	out.Entries = maps.Clone(data.Entries)
	out.VaultOpens = slices.Clone(data.VaultOpens)
	out.GitHubReads = slices.Clone(data.GitHubReads)
	s.visible.Store(&out)
	return true
}

func (s *MergeLabels) prune(entries map[string]MergeLabel, at time.Time) {
	type retained struct {
		id      string
		order   int
		pending bool
	}
	keep := make([]retained, 0, len(entries))
	j := s.journal
	j.mu.Lock()
	for id, label := range entries {
		st := j.states[id]
		if st == nil || st.Type != Merge || label.Head != text(st.Params, "head") {
			delete(entries, id)
			continue
		}
		keep = append(keep, retained{id, st.order, st.Status == "pending" && at.Before(st.ExpiresAt)})
	}
	j.mu.Unlock()
	if len(keep) <= maxMergeLabels {
		return
	}
	slices.SortFunc(keep, func(a, b retained) int {
		if a.pending != b.pending {
			if a.pending {
				return -1
			}
			return 1
		}
		return b.order - a.order // newest history first
	})
	for _, item := range keep[maxMergeLabels:] {
		delete(entries, item.id)
	}
}

type MergeLabelCandidate struct {
	ID     string
	Params Object
}

// MergeLabelCandidates is read-only: the worker does not even perform expiry
// writes. Unexpired candidates are copied in proposal order, without draft text.
func (j *Journal) MergeLabelCandidates(at time.Time) []MergeLabelCandidate {
	j.mu.Lock()
	defer j.mu.Unlock()
	if j.failed || j.isStopping() {
		return nil
	}
	var out []MergeLabelCandidate
	for _, p := range ordered(j.active) {
		if p.Type == Merge && p.Status == "pending" && at.Before(p.ExpiresAt) &&
			(p.MergeLabel == nil || p.MergeLabel.Title == "") {
			out = append(out, MergeLabelCandidate{p.ID, maps.Clone(p.Params)})
		}
	}
	return out
}

// Apply joins a sidecar label to a homepage item, never to a Proposal or Frozen.
func (s MergeLabelSnapshot) Apply(item *IncomingItem, at time.Time) {
	m := item.Merge
	if m == nil || m.Title != "" {
		return // old merge_display is still shown
	}
	l, ok := s.Entries[item.ID]
	if !ok || l.Head != m.head {
		return
	}
	m.MergeDisplay, m.LabelState, m.LabelFailure, m.LabelRetry = l.MergeDisplay, l.State, l.Failure, !l.NextAttempt.IsZero()
	if l.State == MergeLabelPaused && !at.Before(l.NextAttempt) {
		if l.Failure != "" {
			m.LabelState = MergeLabelFailed
		} else {
			m.LabelState = "" // due for its first read
		}
	}
}

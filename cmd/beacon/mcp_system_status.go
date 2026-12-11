package main

import (
	"context"
	"encoding/json"
	"os"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/buildinfo"
)

const mcpGetSystemStatus = "get_system_status"
const systemStatusLimit = 32_000

var (
	signalCommitPattern = regexp.MustCompile(`^[0-9a-f]{7,64}$`)
	statusClientPattern = regexp.MustCompile(`^beacon-[a-z]+/[A-Za-z0-9_.+-]{1,40} \([0-9a-f]{7,40}(\+modified)?; contracts/[0-9]{1,3}\)$`)
	statusNamePattern   = regexp.MustCompile(`^[a-z][a-z0-9_.-]{0,63}$`)
	statusSourcePattern = regexp.MustCompile(`^[a-z][a-z0-9_]{0,63}$`)
)

type signalObservation struct {
	version, commit, serverInfo string
	formats                     []int
	checkedAt                   time.Time
}

func (f *mcpForwarder) learnSignalInitialize(answer any, byID map[any]mcpDecoration) {
	if batch, ok := answer.([]any); ok {
		for _, item := range batch {
			f.learnSignalInitialize(item, byID)
		}
		return
	}
	m, _ := answer.(map[string]any)
	if !mcpRPCObject(m) || m["method"] != nil || m["error"] != nil || !byID[mcpID(m["id"])].initialize {
		return
	}
	result, _ := m["result"].(map[string]any)
	info, _ := result["serverInfo"].(map[string]any)
	v := statusMatch(info["version"], buildinfo.VersionPattern)
	if v == "" || string(f.key.Redact([]byte(v))) != v {
		return
	}
	f.protoMu.Lock()
	f.signalStatus.serverInfo = v
	if f.signalStatus.version == "" {
		f.signalStatus.checkedAt = time.Now().UTC()
	}
	f.protoMu.Unlock()
}

func (f *mcpForwarder) observedSignal() signalObservation {
	if f.isRefused() {
		return signalObservation{}
	}
	f.protoMu.RLock()
	defer f.protoMu.RUnlock()
	return f.signalStatus
}

func compactSystemStatus(peer signalObservation) approval.Object {
	b := buildinfo.Current()
	short := func(v, c string) string {
		if c == "" || c == buildinfo.UnknownCommit {
			return v
		}
		revision, suffix, _ := strings.Cut(c, "+")
		v += "@" + revision[:min(len(revision), 7)]
		if suffix == "modified" {
			v += "+modified"
		}
		return v
	}
	var signal any
	if peer.version != "" {
		signal = short(peer.version, peer.commit)
	} else if peer.serverInfo != "" {
		signal = peer.serverInfo
	}
	out := approval.Object{"beacon": short(b.Version, b.Commit), "signal": signal, "contracts": []any{b.Format, peer.formats}}
	if !peer.checkedAt.IsZero() {
		out["checked_at"] = peer.checkedAt.Format(time.RFC3339)
	}
	return out
}

func (f *mcpForwarder) systemStatus(ctx context.Context, req sessionRequest) approval.Object {
	view := sessionUnavailable()
	if req.signalFailure.capability != "" {
		view = capabilityUnavailable(req.signalFailure.capability)
	}
	// Local diagnostics run alongside the remote read, so a stalled Signal
	// request cannot spend the deadline they need.
	reader := req.playbook
	reader.dir = req.statusDir
	type local struct{ collector, attention approval.Object }
	locals := make(chan local, 1)
	go func() {
		locals <- local{sessionBeaconHealth(ctx, req.statusDir, reader.binding, time.Now()), readApprovalAttention(ctx, req.statusDir, true)}
	}()
	if req.signal != nil {
		reply, failure := req.signal(ctx, mcpGetSystemStatus, map[string]any{})
		if failure.capability != "" {
			view = capabilityUnavailable(failure.capability)
		}
		if failure.reason == "" && !f.isRefused() {
			if projected, peer := projectSignalStatus(reply); projected != nil {
				view = projected
				f.protoMu.Lock()
				peer.serverInfo = f.signalStatus.serverInfo
				peer.checkedAt = time.Now().UTC()
				f.signalStatus = peer
				f.protoMu.Unlock()
			}
		}
	}
	peer := f.observedSignal()
	b := buildinfo.Current()
	var install doctorReport
	if home, err := os.UserHomeDir(); err == nil && filepath.IsAbs(home) && !containsConnectControl(home) {
		self, _ := os.Executable()
		install.inspectInstall(home, filepath.Join(home, ".local/bin/beacon"), self)
	}
	beacon := approval.Object{"version": b.Version, "commit": b.Commit, "format": b.Format, "receipt_matches": install.ReceiptMatches}
	signal := sessionUnavailable()
	if !peer.checkedAt.IsZero() {
		signal = approval.Object{"checked_at": peer.checkedAt.Format(time.RFC3339)}
		if peer.serverInfo != "" {
			signal["serverInfo"] = approval.Object{"version": peer.serverInfo}
		}
		if peer.version != "" {
			signal["version"], signal["commit"] = peer.version, nullableStatusText(peer.commit)
		}
		if peer.formats != nil {
			signal["formats"] = peer.formats
		}
	}
	mismatch := sessionUnavailable()
	if peer.formats != nil {
		caps := approval.SignalCapabilities{Contracts: &approval.PeerContracts{Formats: peer.formats}}
		mismatch = approval.Object{"contracts_format_mismatch": !caps.Compatible()}
	}
	playbook := sessionUnavailable()
	if !reader.denied(ctx) {
		if cached := reader.load(); cached.Snapshot.Org.valid() && !reader.denied(ctx) {
			playbook = cached.Snapshot.result(true)
			playbook["source"], playbook["stale"] = "cache", true
			delete(playbook, "core")
			delete(playbook, "core_truncated")
			delete(playbook, "routines")
			delete(playbook, "routines_truncated")
		}
	}
	l := <-locals
	collector, attention := l.collector, l.attention
	if attention == nil {
		attention = sessionUnavailable()
	}
	beacon["record_delivery"] = takeRecordDelivery(attention)
	beacon["approvals"] = attention
	if f.isRefused() {
		view, playbook, signal, mismatch = sessionUnavailable(), sessionUnavailable(), sessionUnavailable(), sessionUnavailable()
	}
	out := approval.Object{"beacon": beacon, "signal": signal, "playbook": playbook, "collector": collector, "mismatch": mismatch, "signal_view": view}
	if rows, ok := attention["pending_proposals"].([]approval.Object); ok {
		// Only the rows compete for the remaining space, not the summary or
		// the other diagnostics. Keep whole rows and links in proposal order.
		delete(attention, "pending_proposals")
		budget := systemStatusLimit - (sessionSize(out) - sessionSize(attention))
		sessionPutList(attention, "pending_proposals", rows, budget, false)
	}
	return out
}

// Project the server view separately. Never merge its reports, identities or
// arbitrary fields into Beacon's local facts. No remote prose or key IDs.
func projectSignalStatus(reply map[string]any) (approval.Object, signalObservation) {
	peer := signalObservation{}
	remote, _ := reply["signal"].(map[string]any)
	peer.version = statusMatch(remote["version"], buildinfo.VersionPattern)
	peer.commit = statusMatch(remote["commit"], signalCommitPattern)
	if peer.version == "" || remote["commit"] != nil && peer.commit == "" {
		return nil, signalObservation{}
	}
	signal := approval.Object{"version": peer.version, "commit": nullableStatusText(peer.commit)}
	if contracts, ok := remote["contracts"].(map[string]any); ok {
		if formats, ok := contracts["formats"].([]any); ok && len(formats) <= 16 {
			valid := make([]int, 0, len(formats))
			for _, v := range formats {
				if n, ok := statusInt(v, 999); ok {
					valid = append(valid, int(n))
				}
			}
			if len(valid) == len(formats) {
				peer.formats = valid
				signal["contracts"] = approval.Object{"formats": valid}
			}
		}
	}
	view := approval.Object{"signal": signal}
	if src, ok := reply["beacon"].(map[string]any); ok {
		view["beacon"] = statusBeaconReports(src)
	}
	if src, ok := reply["playbook"].(map[string]any); ok {
		if org := statusRelease(src); org != nil {
			if role, ok := src["role"].(map[string]any); ok {
				if pin := statusRelease(role); pin != nil {
					org["role"] = pin
				}
			}
			view["playbook"] = org
		}
	}
	if src, ok := reply["collector"].([]any); ok {
		rows := make([]approval.Object, 0, min(len(src), 64))
		for _, raw := range src[:min(len(src), 64)] {
			row, _ := raw.(map[string]any)
			name := statusMatch(row["source"], statusSourcePattern)
			status, _ := row["status"].(string)
			observed := statusTime(row["observed_at"])
			every, good := statusInt(row["every_seconds"], 1<<53-1)
			stale, hasStale := row["stale"].(bool)
			last := statusTime(row["last_success"])
			if name == "" || (status != "ok" && status != "limited" && status != "failing") || observed == "" ||
				!good || every == 0 || !hasStale || row["last_success"] != nil && last == "" {
				continue
			}
			rows = append(rows, approval.Object{"source": name, "status": status, "observed_at": observed,
				"last_success": nullableStatusText(last), "every_seconds": every, "stale": stale})
		}
		sessionPutList(view, "collector", rows, 9300, len(rows) != len(src))
	}
	if src, ok := reply["mismatch"].(map[string]any); ok {
		out := statusMismatch(src)
		if reported, ok := src["contracts_format_mismatch"].(bool); ok {
			out["contracts_format_mismatch"] = reported
		}
		if len(out) != 0 {
			view["mismatch"] = out
		}
	}
	if sessionSize(view) > 10000 {
		return nil, signalObservation{}
	}
	return view, peer
}

func statusBeaconReports(src map[string]any) approval.Object {
	out := approval.Object{}
	for _, role := range []string{"collector", "approval_app", "assistant"} {
		if v, exists := src[role]; exists && v == nil {
			out[role] = nil
		} else if obj, ok := v.(map[string]any); ok {
			r := approval.Object{}
			if id, _ := obj["id"].(string); approval.ValidID(id, "act") {
				r["id"] = id
			}
			if keys, ok := obj["keys"].([]any); ok {
				reports := make([]approval.Object, 0, min(len(keys), 8))
				for _, raw := range keys[:min(len(keys), 8)] {
					k, ok := raw.(map[string]any)
					if !ok {
						continue
					}
					reports = append(reports, approval.Object{"last_used_at": nullableStatusText(statusTime(k["last_used_at"])),
						"last_client": nullableStatusText(statusMatch(k["last_client"], statusClientPattern)), "last_client_self_reported": true})
				}
				r["keys"] = reports
				if len(reports) != len(keys) {
					r["keys_truncated"] = true
				}
			}
			out[role] = r
		}
	}
	if s, ok := src["snapshot"].(map[string]any); ok {
		v := statusMatch(s["version"], buildinfo.VersionPattern)
		c := statusMatch(s["commit"], buildinfo.CommitPattern)
		at := statusTime(s["checked_at"])
		if format, good := statusInt(s["format"], 999); good && v != "" && c != "" && at != "" {
			p := statusMismatch(s)
			p["version"], p["commit"], p["format"], p["checked_at"], p["self_reported"] = v, c, format, at, true
			p["signal_commit"] = nullableStatusText(statusMatch(s["signal_commit"], signalCommitPattern))
			out["snapshot"] = p
		}
	}
	return out
}

func statusMismatch(src map[string]any) approval.Object {
	out := approval.Object{}
	if v := statusNames(src["advertised_failed"]); v != nil {
		out["advertised_failed"] = v
	}
	if missing, ok := src["missing"].([]any); ok && len(missing) <= 64 {
		rows := make([]approval.Object, 0, len(missing))
		for _, raw := range missing {
			m, _ := raw.(map[string]any)
			name, features := statusMatch(m["capability"], statusNamePattern), statusNames(m["features"])
			if name == "" || features == nil {
				return out
			}
			rows = append(rows, approval.Object{"capability": name, "features": features})
		}
		out["missing"] = rows
	}
	return out
}

func statusNames(raw any) []string {
	values, ok := raw.([]any)
	if !ok || len(values) > 64 {
		return nil
	}
	out := make([]string, 0, len(values))
	for _, value := range values {
		if s := statusMatch(value, statusNamePattern); s != "" {
			out = append(out, s)
		} else {
			return nil
		}
	}
	return out
}

func statusRelease(src map[string]any) approval.Object {
	release, ok := statusInt(src["release"], 1<<53-1)
	if hash := statusMatch(src["manifest_sha256"], playbookHash); hash != "" && ok {
		return approval.Object{"release": release, "manifest_sha256": hash}
	}
	return nil
}

func statusInt(v any, max int64) (int64, bool) {
	n, _ := v.(json.Number)
	x, err := strconv.ParseInt(string(n), 10, 64)
	return x, err == nil && x >= 0 && x <= max
}

func statusTime(v any) string {
	s, _ := v.(string)
	if t, err := time.Parse(time.RFC3339Nano, s); err == nil && len(s) <= 40 {
		return t.UTC().Format(time.RFC3339Nano)
	}
	return ""
}

func statusMatch(v any, pattern *regexp.Regexp) string {
	s, _ := v.(string)
	if pattern.MatchString(s) {
		return s
	}
	return ""
}

func nullableStatusText(s string) any {
	if s == "" {
		return nil
	}
	return s
}

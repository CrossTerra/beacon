package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strconv"
	"strings"
	"time"

	"github.com/CrossTerra/beacon/internal/actionexec"
	"github.com/CrossTerra/beacon/internal/actsocket"
	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/buildinfo"
	"github.com/CrossTerra/beacon/internal/localstate"
)

type doctorFinding struct {
	Code string `json:"code"`
	Who  string `json:"who"`
	Fix  string `json:"fix"`
}

type doctorSignal struct {
	Status string `json:"status"`
	Origin string `json:"origin"`
	Handle string `json:"handle"`
}

type doctorService struct {
	Loaded  *bool `json:"loaded"`
	Running *bool `json:"running"`
	Socket  *bool `json:"socket_answers"`
}

type doctorReport struct {
	SchemaVersion  int                        `json:"schema_version"`
	Version        string                     `json:"version"`
	Commit         string                     `json:"commit"`
	ReceiptMatches *bool                      `json:"receipt_matches"`
	Service        doctorService              `json:"service"`
	ReviewOrigin   string                     `json:"review_origin"`
	Passkeys       *int                       `json:"passkeys_enrolled"`
	Signal         doctorSignal               `json:"signal"`
	SignalPeer     *approval.SignalPeer       `json:"signal_peer,omitempty"`
	RecordDelivery approval.Object            `json:"record_delivery,omitempty"`
	Collector      doctorCollector            `json:"collector"`
	GoogleActions  string                     `json:"google_actions"`
	Providers      *actionexec.ProviderConfig `json:"providers,omitempty"`
	MCPApps        []doctorApp                `json:"mcp_apps"`
	Findings       []doctorFinding            `json:"findings"`
	Notices        []string                   `json:"notices,omitempty"`

	openCodeDiscovered bool
	exit               int
}

func (r *doctorReport) finding(code, who, fix string, unknown bool) {
	r.Findings = append(r.Findings, doctorFinding{code, who, fix})
	r.exit = max(r.exit, 1)
	if unknown {
		r.exit = 2
	}
}

func doctorValue[T any](v T) *T { return &v }

func (a *app) cmdDoctor(ctx context.Context, args []string) error {
	const usage = "usage: beacon doctor [--json] [--google-actions]"
	var jsonOutput, googleActions bool
	for _, arg := range args {
		switch {
		case !jsonOutput && (arg == "--json" || arg == "-json"):
			jsonOutput = true
		case !googleActions && arg == "--google-actions":
			googleActions = true
		default:
			fmt.Fprintln(a.stderr, usage)
			return exitError{2}
		}
	}
	self, _ := os.Executable()
	r := a.inspectDoctor(ctx, runtime.GOOS, self, googleActions)
	var err error
	if jsonOutput {
		err = json.NewEncoder(a.stdout).Encode(r)
	} else {
		_, err = io.WriteString(a.stdout, r.human())
	}
	if err != nil {
		fmt.Fprintln(a.stderr, "Beacon could not write its diagnostic report.")
		return exitError{2}
	}
	if r.exit != 0 {
		return exitError{r.exit}
	}
	return nil
}

func (a *app) inspectDoctor(ctx context.Context, platform, self string, googleActions bool) doctorReport {
	build := buildinfo.Current()
	r := doctorReport{SchemaVersion: 1, Version: build.Version, Commit: build.Commit, Signal: doctorSignal{Status: "unknown"},
		Collector: doctorCollector{Mode: "unknown", Coverage: []doctorCoverage{}}, GoogleActions: "unknown",
		MCPApps: []doctorApp{}, Findings: []doctorFinding{}}
	home, homeErr := os.UserHomeDir()
	if homeErr != nil || !filepath.IsAbs(home) || containsConnectControl(home) {
		r.finding("home_unknown", "person", "Run Beacon from your login account with its normal HOME.", true)
		return r
	}
	bin := filepath.Join(home, ".local/bin/beacon")
	r.inspectInstall(home, bin, self)
	r.Service = a.doctorServiceStatus(ctx, platform)
	switch {
	case r.Service.Loaded == nil || r.Service.Running == nil:
		r.finding("service_unknown", "assistant", "Retry from the person's login session. If still unknown, ask the person to check their user service manager.", true)
	case !*r.Service.Loaded:
		r.finding("service_not_loaded", "person", "Start Beacon with the service controls in the install guide, or use the trusted installer if it is not installed.", false)
	case !*r.Service.Running:
		r.finding("service_not_running", "assistant", "Check beacon logs --service and ask the person before changing the service.", false)
	}
	r.inspectMCP(home, bin, platform)
	dir, err := localstate.Dir("", false)
	if err != nil {
		r.inspectOpenCode(ctx, home, "")
		if errors.Is(err, os.ErrNotExist) {
			r.GoogleActions = "not_configured"
			r.finding("setup_missing", "person", "No setup was found in this login account's default location. If this is a new install, use the trusted installer and enroll your passkey in your browser.", false)
		} else {
			r.finding("state_unknown", "person", "Ask the Beacon maintainer to check the private state directory. Do not delete or replace it.", true)
		}
		return r
	}
	r.inspectOpenCode(ctx, home, dir)
	ctxSocket, cancel := context.WithTimeout(ctx, 2*time.Second)
	r.Service.Socket = doctorValue(proposalSocketReady(ctxSocket, dir))
	cancel()
	if !*r.Service.Socket && (r.Service.Running == nil || *r.Service.Running) {
		r.finding("socket_unavailable", "assistant", "Check beacon logs --service, then retry beacon act types. Ask the person before restarting Beacon.", false)
	}
	if *r.Service.Socket {
		r.inspectRecordDelivery(ctx, dir)
	}
	r.inspectReview(ctx, dir, a.tailscale)
	r.inspectPasskeys(dir)
	providers := actionexec.ReadProviderConfig(actionexec.ProviderConfigPath(dir))
	providers.Problems = nil // Details (including operator-selected keys) are only in provider check.
	r.Providers = &providers
	if providers.Status == "invalid" {
		r.finding("provider_config_invalid", "person", "Run beacon provider check locally and fix the reported settings.", false)
	}
	settings, settingsErr := actionexec.LoadSettings(dir) // nonsecret settings and preparation only
	managed := r.inspectSignal(ctx, dir, settings, settingsErr)
	if settingsErr == nil {
		r.inspectGoogleActions(ctx, dir, settings.Google, googleActions, a.transport)
	}
	r.inspectCollector(dir, managed, a.now())
	return r
}

func (r *doctorReport) inspectInstall(home, bin, self string) {
	const reinstall = "Use the trusted install command. Do not overwrite an unrecognized binary or receipt."
	_, err := os.Lstat(filepath.Join(filepath.Dir(bin), installReceiptName))
	switch {
	case errors.Is(err, os.ErrNotExist):
		r.finding("install_receipt_missing", "assistant", "Show the person the trusted install guide if Beacon is new. If they already installed it, ask them or the maintainer to check the missing receipt; do not overwrite the binary.", false)
	case err != nil:
		r.finding("install_receipt_unknown", "person", reinstall, true)
	case !(installedService{bin: bin}).recordedBinary():
		r.ReceiptMatches = doctorValue(false)
		r.finding("install_receipt_mismatch", "person", reinstall, false)
	default:
		if _, err := installedConnectBinary(home, self); err != nil {
			r.finding("not_installed_binary", "assistant", "Run ~/.local/bin/beacon doctor instead of the checkout build or another copy.", false)
		} else {
			r.ReceiptMatches = doctorValue(true)
		}
	}
}

// inspectRecordDelivery asks the live service whether ordered record delivery stopped at a refused record.
// It reports only the record and action types and the stop time. An older service gives no answer.
func (r *doctorReport) inspectRecordDelivery(ctx context.Context, dir string) {
	attention := readApprovalAttention(ctx, dir, false)
	if attention == nil {
		return
	}
	delivery, _ := attention["record_delivery"].(approval.Object)
	if delivery == nil {
		return
	}
	r.RecordDelivery = delivery
	if delivery["blocked"] == true {
		r.finding("record_delivery_blocked", "person", "Record delivery to Signal stopped at a refused record, and later records wait in order. Update Signal if needed, then run beacon act resume-delivery.", false)
	}
}

func (r *doctorReport) inspectReview(ctx context.Context, dir string, run localstate.TailCommand) {
	o, err := localstate.Load(dir)
	if err != nil {
		r.finding("review_origin_unknown", "person", "Ask the Beacon maintainer to check the review setup. Do not reset passkeys or change origin as a test.", true)
		return
	}
	r.ReviewOrigin = o.URL()
	ctx, cancel := context.WithTimeout(ctx, 15*time.Second)
	defer cancel()
	if err := localstate.CheckServe(ctx, o, run); errors.Is(err, localstate.ErrServeUnreadable) {
		r.finding("serve_check_unknown", "person", "Run beacon status --review from the login session. Check that Tailscale is installed and connected.", true)
	} else if err != nil {
		r.finding("serve_check_failed", "person", "Run beacon status --review for the specific Tailscale problem. Restore the private Beacon route; do not use Funnel.", false)
	}
}

func (r *doctorReport) inspectPasskeys(dir string) {
	const fix = "Ask the Beacon maintainer to check enrollment. Do not delete passkey files or reset them as a test."
	info, err := approval.CheckPrivate(filepath.Join(dir, "journal.log"), 0o600)
	if err != nil || info.Size() > 64<<20 {
		r.finding("passkeys_unknown", "person", fix, true)
		return
	}
	added, reset, err := approval.PasskeyMarks(dir)
	_, listErr := approval.CheckPrivate(filepath.Join(dir, "passkeys.json"), 0o600)
	switch {
	case err != nil || added > reset && listErr != nil || added <= reset && !errors.Is(listErr, os.ErrNotExist):
		r.finding("passkeys_unknown", "person", fix, true)
	case added > reset:
		r.Passkeys = doctorValue(1) // The journal supports one active enrollment.
	default:
		r.Passkeys = doctorValue(0)
		r.finding("passkeys_not_enrolled", "person", "Register your passkey using the installer link and code. If it expired, follow the reissue steps in the install guide.", false)
	}
}

// inspectSignal returns whether the collector layout is managed by Signal preparation.
// A paired assistant on an administrator-made install does not change its collector layout.
func (r *doctorReport) inspectSignal(ctx context.Context, dir string, s actionexec.Settings, err error) bool {
	if err == nil && s.Signal != nil && s.Signal.Paired() {
		p, loadErr := localstate.LoadSignalPreparation(dir)
		if loadErr != nil || p == nil || p.Origin != s.Signal.Origin || p.Handle != s.Signal.Handle || p.CheckInstance(dir) != nil {
			err = errors.New("pairing preparation could not be confirmed")
		}
	}
	switch {
	case err != nil:
		r.finding("signal_setup_unknown", "person", "Keep the setup files in place and ask the Beacon maintainer to check the Signal setup.", true)
	case s.Signal == nil:
		r.Signal.Status = "not_configured"
		if path, err := configPath(""); err == nil {
			if peer := legacyCollectorPeer(dir, path); peer != nil {
				r.SignalPeer, _ = approval.LoadSignalPeer(dir, peer.Origin, peer.Person)
			}
		}
		r.finding("signal_not_configured", "person", "Sign in to your trusted Signal site, use Pair Beacon, and enter the new code at beacon setup --pair's hidden prompt.", false)
	default:
		managed := s.Signal.Paired()
		r.Signal = doctorSignal{Status: "unconfirmed", Origin: s.Signal.Origin, Handle: "@" + s.Signal.Handle}
		r.SignalPeer, _ = approval.LoadSignalPeer(dir, s.Signal.Origin, s.Signal.Person)
		var paired *bool
		if r.Service.Socket != nil && *r.Service.Socket {
			paired = pairingAtStartup(ctx, dir, s.Signal)
		}
		switch {
		case paired != nil && *paired:
			r.Signal.Status = "paired"
		case paired != nil && !managed:
			r.Signal.Status = "legacy_configured"
			r.finding("signal_legacy_configured", "person", "Use beacon setup --pair as described for an existing collector in the install guide. Keep your existing collector and keys in place.", false)
		default:
			if managed {
				r.Signal.Status = "prepared"
			}
			r.finding("signal_pairing_unconfirmed", "person", "Doctor could not confirm pairing from the running service. Check the service log. If pairing was interrupted, keep the review origin and setup files unchanged and follow the install guide before retrying.", true)
		}
		return managed
	}
	return false
}

func pairingAtStartup(ctx context.Context, dir string, s *actionexec.SignalSettings) *bool {
	ctx, cancel := context.WithTimeout(ctx, 2*time.Second)
	defer cancel()
	b, err := actsocket.Call(ctx, dir, approval.Object{"op": "pairing-status"}, 0)
	obj, parseErr := approval.ParseObject(b)
	paired, ok := obj["paired"].(bool)
	if err != nil || parseErr != nil || len(obj) != 3 || !ok || obj["origin"] != s.Origin || obj["handle"] != s.Handle {
		return nil // The old bare {"paired":false} is not evidence of an absent assistant.
	}
	return &paired
}

func doctorPrivateRead(path string, limit int64) ([]byte, error) {
	f, err := approval.OpenPrivate(path, os.O_RDONLY)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil || int64(len(b)) > limit {
		return nil, errors.New("diagnostic record could not be read")
	}
	return b, nil
}

func (r doctorReport) human() string {
	yesNo := func(v *bool) string {
		if v == nil {
			return "could not tell"
		}
		if *v {
			return "yes"
		}
		return "no"
	}
	value := func(s string) string {
		if s == "" {
			return "not known"
		}
		return s
	}
	passkeys := "could not tell"
	if r.Passkeys != nil {
		passkeys = strconv.Itoa(*r.Passkeys)
	}
	s := fmt.Sprintf("Beacon %s (commit: %s)\nRunning copy matches install receipt: %s\nService loaded: %s; running: %s; answers on its local socket: %s\nReview address: %s\nPasskeys enrolled: %s\n",
		r.Version, value(r.Commit), yesNo(r.ReceiptMatches), yesNo(r.Service.Loaded), yesNo(r.Service.Running), yesNo(r.Service.Socket), value(r.ReviewOrigin), passkeys)
	if r.Providers != nil {
		s += fmt.Sprintf("Provider settings: %s\n", r.Providers.Status)
	}
	signal := map[string]string{"unknown": "could not tell", "not_configured": "not set up", "prepared": "setup saved; activation not confirmed", "paired": "paired when the service started", "legacy_configured": "older setup without assistant pairing", "unconfirmed": "pairing could not be confirmed"}[r.Signal.Status]
	s += fmt.Sprintf("Signal: %s", signal)
	if r.Signal.Origin != "" {
		s += fmt.Sprintf(" at %s for %s", r.Signal.Origin, r.Signal.Handle)
	}
	if peer := r.SignalPeer; peer != nil {
		s += fmt.Sprintf("\nSignal capabilities: %s (checked %s; %d earlier observations)", peer.Status, peer.CheckedAt.Format(time.RFC3339), len(peer.Previous))
		if peer.CheckProblem != "" {
			s += fmt.Sprintf("\n  Last capability check: %s (earlier checks are history)", peer.CheckProblem)
		}
		if peer.Signal != nil {
			s += fmt.Sprintf("\n  Server %s (commit: %s), contract formats %v; Beacon %s, format %d", peer.Signal.Version, value(peer.Signal.Commit), peer.Contracts.Formats, peer.Beacon.Version, peer.Beacon.Format)
			if !peer.Compatible() {
				s += "\n  contracts_format_mismatch"
			}
			s += fmt.Sprintf("\n  Advertised: %v", peer.Names)
		}
		for _, gap := range peer.Missing {
			s += fmt.Sprintf("\n  %s: %s (%v)", approval.SignalCapabilityMissing, gap.Name, gap.Features)
		}
		if len(peer.AdvertisedFailed) != 0 {
			s += fmt.Sprintf("\n  advertised_failed: %v", peer.AdvertisedFailed)
		}
	}
	if r.RecordDelivery != nil {
		line, _, _ := strings.Cut(formatRecordDelivery(r.RecordDelivery), "\n")
		s += "\n" + line
	}
	google := map[string]string{"unknown": "could not tell", "not_configured": "not configured", "not_checked": "configured; read grant not checked",
		"read_refused": "read grant check did not pass", "read_verified": "read grant verified; write grant not checked"}[r.GoogleActions]
	s += fmt.Sprintf("\nGoogle actions: %s", google)
	collector := map[string]string{"unknown": "could not tell", "off": "not set up to collect", "dry-run": "preview only", "send": "configured to send"}[r.Collector.Mode]
	s += fmt.Sprintf("\nCollector: %s\n", collector)
	for _, c := range r.Collector.Coverage {
		label := map[string]string{"ok": "last recorded coverage looks good", "failing": "repeated failures", "limited": "coverage limited", "missing": "no recorded coverage"}[c.Status]
		s += fmt.Sprintf("  %s: %s", c.Source, label)
		if c.LastPass != nil {
			s += "; last pass " + c.LastPass.UTC().Format(time.RFC3339)
		}
		if c.LastSuccess != nil {
			s += "; last success " + c.LastSuccess.UTC().Format(time.RFC3339)
		}
		if c.Failures != 0 {
			s += fmt.Sprintf("; %d failed in a row", c.Failures)
		}
		s += "\n"
	}
	for _, app := range r.MCPApps {
		label := map[string]string{
			"recorded": "registration recorded", "not_recorded": "no recorded registration",
			"not_checked": "not checked; check the app's MCP list", "changed": "settings changed; check the app's MCP list",
			"unknown": "registration could not be confirmed",
		}[app.Registration]
		s += fmt.Sprintf("AI app (%s): %s\n", app.App, label)
	}
	for _, notice := range r.Notices {
		s += "Notice: " + notice + "\n"
	}
	if r.openCodeDiscovered {
		s += openCodeDoctorPATH + "\n"
	}
	if len(r.Findings) == 0 {
		s += "No local problems found."
		if r.GoogleActions != "read_verified" {
			s += " Credentials were not checked."
		}
		s += "\n"
	}
	for _, f := range r.Findings {
		s += fmt.Sprintf("- %s: %s\n", f.Who, f.Fix)
	}
	return s
}

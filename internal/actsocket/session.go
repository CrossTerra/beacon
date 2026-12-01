package actsocket

import (
	"encoding/json"
	"errors"
	"io"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"slices"
	"strconv"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
)

type auditPeer struct {
	pid                   int
	uid, session, version uint32
}
type processID struct {
	unique  uint64
	version uint32
}
type coalitions [2]uint64

func (c coalitions) valid() bool { return c[0] != 0 && c[1] != 0 }

type sessionReader struct {
	token      func(*net.UnixConn) auditPeer
	self       func() uint32
	identity   func(int) processID
	coalitions func(int, uint32) coalitions
	holds      func(*net.UnixConn, auditPeer) bool
	boot       func() string
	bootTime   func() time.Time
	uptime     func() (time.Duration, bool)
}

type sessionPolicy struct {
	read        sessionReader
	own         coalitions
	asid        uint32
	history     []coalitions
	unavailable string
	boot        string
	bootTime    time.Time
	tracked     bool
}

func initSessionPolicy(dir string, r sessionReader, probe func(func(int) coalitions) coalitions, j *approval.Journal) sessionPolicy {
	p := sessionPolicy{read: r, unavailable: "unsupported"}
	if r.token == nil {
		return p
	}
	if b := r.boot(); bootID(b) {
		p.boot = b
	}
	if r.bootTime != nil {
		p.bootTime = r.bootTime()
	}
	read := func(pid int) coalitions { return r.coalitions(pid, 0) }
	p.asid, p.own = r.self(), read(os.Getpid())
	p.unavailable = "service_coalition_unavailable"
	if !p.own.valid() {
		return p
	}
	if probe(read) != p.own {
		p.unavailable = "coalition_self_check_failed"
		return p
	}
	p.unavailable = "coalition_history_unavailable"
	if p.boot == "" {
		return p
	}
	pairs, err := saveCoalitionHistory(dir, p.boot, p.own, func() bool {
		return j != nil && !j.RunStartedThisBoot(p.bootTime)
	})
	if errors.Is(err, errUntrackedCoalitionHistory) {
		p.unavailable = "untracked_service_this_boot"
		return p
	}
	if err != nil {
		return p
	}
	p.history = pairs
	p.tracked = true
	if !validAuditSession(p.asid) {
		p.unavailable = "audit_unavailable"
		return p
	}
	p.unavailable = ""
	return p
}

func childCoalitions(read func(int) coalitions) coalitions {
	// A fixed, trusted system binary blocks reading an empty pipe. It inherits no Beacon state or credentials.
	cmd := exec.Command("/bin/cat")
	cmd.Env = []string{"PATH=/usr/bin:/bin", "LANG=C"}
	in, err := cmd.StdinPipe()
	if err != nil {
		return coalitions{}
	}
	defer in.Close()
	if cmd.Start() != nil {
		return coalitions{}
	}
	c := read(cmd.Process.Pid)
	_ = in.Close()
	if cmd.Wait() != nil {
		return coalitions{}
	}
	return c
}

const coalitionHistoryFile = "window-coalitions.json"
const coalitionHistoryLimit = 256 << 10

var errUntrackedCoalitionHistory = errors.New("missing coalition history for a boot with a run start")

const untrackedCoalitionMessage = "Approve-all is unavailable until you restart this Mac: a run may have started without coalition history."

type coalitionHistory struct {
	Boot  string       `json:"boot"`
	Pairs []coalitions `json:"pairs"`
}

func bootID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i, c := range s {
		if i == 8 || i == 13 || i == 18 || i == 23 {
			if c != '-' {
				return false
			}
			continue
		}
		if !(c >= '0' && c <= '9' || c >= 'a' && c <= 'f' || c >= 'A' && c <= 'F') {
			return false
		}
	}
	return true
}

// Listen runs under the instance lock, before serving any proposal. A write failure disables coverage.
func saveCoalitionHistory(dir, boot string, own coalitions, freshSafe func() bool) ([]coalitions, error) {
	path := filepath.Join(dir, coalitionHistoryFile)
	h := coalitionHistory{Boot: boot}
	f, err := approval.OpenPrivate(path, os.O_RDONLY)
	if err == nil {
		b, readErr := io.ReadAll(io.LimitReader(f, coalitionHistoryLimit+1))
		closeErr := f.Close()
		if readErr != nil || closeErr != nil || len(b) > coalitionHistoryLimit || json.Unmarshal(b, &h) != nil || !bootID(h.Boot) || len(h.Pairs) == 0 {
			return nil, errPeer
		}
		if h.Boot != boot {
			h = coalitionHistory{Boot: boot}
		}
		for _, p := range h.Pairs {
			if !p.valid() {
				return nil, errPeer
			}
		}
	} else if !errors.Is(err, os.ErrNotExist) {
		return nil, err
	} else if freshSafe == nil || !freshSafe() {
		return nil, errUntrackedCoalitionHistory
	}
	if !slices.Contains(h.Pairs, own) {
		h.Pairs = append(h.Pairs, own)
	}
	b, err := json.Marshal(h)
	if err != nil || len(b) > coalitionHistoryLimit {
		return nil, errPeer
	}
	if err := approval.WritePrivate(path, b); err != nil {
		return nil, err
	}
	return h.Pairs, nil
}

func validAuditSession(id uint32) bool { return id >= 100000 && id != ^uint32(0) }

func (p sessionPolicy) readToken(c *net.UnixConn) auditPeer {
	if p.read.token == nil {
		return auditPeer{}
	}
	return p.read.token(c)
}

func (p sessionPolicy) inspect(c *net.UnixConn, peer auditPeer, uid int) approval.WindowPeer {
	v := approval.WindowPeer{PID: peer.pid, PIDVersion: peer.version, AuditSession: peer.session, ServiceSession: p.asid, ServiceCoalitions: p.own}
	var id processID
	if p.unavailable == "" && peer.pid > 0 {
		id = p.read.identity(peer.pid)
	}
	switch {
	case p.unavailable != "":
		v.Reason = p.unavailable
	case peer.pid <= 0 || peer.version == 0 || !validAuditSession(peer.session) || peer.uid != uint32(uid):
		v.Reason = "audit_unavailable"
	case id.unique == 0 || id.version != peer.version:
		v.Reason = "peer_changed"
	case !p.read.holds(c, peer):
		v.Reason = "peer_not_holder"
	default:
		v.HoldsConnection = true
		v.UniqueID = id.unique
		v.Coalitions = p.read.coalitions(peer.pid, peer.version)
		switch {
		case p.read.identity(peer.pid) != id || p.readToken(c) != peer:
			v.Reason = "peer_changed"
			v.HoldsConnection = false
		case !coalitions(v.Coalitions).valid():
			v.Reason = "peer_coalition_unavailable"
		case peer.session != p.asid:
			v.Reason = "outside_session"
		default:
			for _, pair := range p.history {
				if v.Coalitions[0] == pair[0] || v.Coalitions[1] == pair[1] {
					v.Reason = "run"
					break
				}
			}
		}
	}
	return v
}

func (p sessionPolicy) diagnostic(v approval.WindowPeer) approval.Object {
	encode := func(c coalitions) any {
		if !c.valid() {
			return nil
		}
		return []string{strconv.FormatUint(c[0], 10), strconv.FormatUint(c[1], 10)}
	}
	rule := v.Reason
	if rule == "" {
		rule = "eligible_peer"
	}
	out := approval.Object{"caller_asid": v.AuditSession, "service_asid": v.ServiceSession,
		"same_login_session": validAuditSession(v.AuditSession) && v.AuditSession == v.ServiceSession,
		"caller_coalitions":  encode(v.Coalitions), "service_coalitions": encode(v.ServiceCoalitions), "holds_connection": v.HoldsConnection, "peer_eligible": v.Reason == "", "rule": rule}
	if rule == "untracked_service_this_boot" {
		out["message"] = untrackedCoalitionMessage
	}
	if rule == "run" && coalitions(v.Coalitions).valid() {
		if c := coalitions(v.Coalitions); p.own.valid() && (c[0] == p.own[0] || c[1] == p.own[1]) {
			out["matched_instance"], out["matched_coalitions"] = "current_service", encode(p.own)
		} else {
			for i, pair := range p.history {
				if c[0] == pair[0] || c[1] == pair[1] {
					out["matched_instance"], out["matched_coalitions"], out["history_entry"] = "earlier_service", encode(pair), i+1
					break
				}
			}
		}
	}
	return out
}

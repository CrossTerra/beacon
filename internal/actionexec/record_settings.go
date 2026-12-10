package actionexec

import (
	"context"
	"encoding/json"
	"errors"
	"time"

	"github.com/CrossTerra/beacon/internal/approval"
	"github.com/CrossTerra/beacon/internal/buildinfo"
	"github.com/CrossTerra/beacon/internal/keychain"
	"github.com/CrossTerra/beacon/internal/localstate"
	"github.com/CrossTerra/beacon/internal/vault"
)

// LegacySignalSnapshot includes all provider settings so setup cannot clobber another edit.
func LegacySignalSnapshot(dir string) (*SignalSettings, [32]byte, error) {
	s, digest, err := loadProviderSettings(dir)
	return s.Signal, digest, err
}

func SaveLegacySignal(lock *approval.OfflineLock, expected [32]byte, next SignalSettings) error {
	if err := lock.Check(); err != nil {
		return err
	}
	if _, err := next.identity(); err != nil {
		return err
	}
	dir := lock.Dir()
	c := ReadProviderConfig(ProviderConfigPath(dir))
	if c.invalid || expected != c.digest || c.settings.Signal != nil {
		return vault.ErrConflict
	}
	doc, err := c.document()
	if err != nil {
		return err
	}
	doc["signal"], _ = json.Marshal(next)
	// Only the legacy binding changes. Keep isolated workflow errors visible; pairing
	// must neither discard that section nor promote it to active configuration.
	return saveProviderDocument(dir, c, doc.check())
}

// SignalSettings is explicit local opt-in to sending the journal, not a routing hint from a proposal.
type SignalSettings struct {
	Origin   string `json:"origin"`
	Actor    string `json:"actor_id"`
	Person   string `json:"person_id"`
	Handle   string `json:"handle"`
	prepared *localstate.SignalPreparation
}

func (s SignalSettings) identity() (approval.SignalIdentity, error) {
	who := approval.SignalIdentity{Person: s.Person, Handle: s.Handle}
	if !who.Valid() || !approval.ValidID(s.Actor, "act") || s.Actor == s.Person {
		return approval.SignalIdentity{}, errSettings
	}
	if _, err := approval.RecordEgress(s.Origin); err != nil {
		return approval.SignalIdentity{}, errSettings
	}
	return who, nil
}

func (s SignalSettings) binding() vault.Binding {
	return vault.SignalRecordBinding(s.Origin, s.Actor)
}

func (s SignalSettings) CollectorActor() string {
	if s.prepared == nil {
		return ""
	}
	return s.prepared.CollectorActor
}

func (s SignalSettings) AssistantActor() string {
	if s.prepared == nil {
		return ""
	}
	return s.prepared.AssistantActor
}

func (s *SignalSettings) Paired() bool { return s != nil && s.prepared != nil }

// PairedCollectorStatePath derives the outbox location from the pairing, not
// editable collector settings. Use only after checking activation and journal.
func (s *SignalSettings) PairedCollectorStatePath(dir string) string {
	if !s.Paired() {
		return ""
	}
	return s.prepared.NewPairedCollector(dir).StatePath()
}

// CheckActivation runs before service replay so interrupted preparation cannot start accepting
// unowned actions. Legacy settings retain their existing delivery behavior.
func (s *SignalSettings) CheckActivation(dir string) error {
	if !s.Paired() {
		return nil
	}
	key, err := s.readKey(dir)
	key.Clear()
	if err != nil {
		return errors.New("paired Signal activation is unavailable; keep the service stopped and check offline setup")
	}
	return nil
}

// CheckLegacyPairing is diagnostic only; it does not activate the managed collector.
func (s *SignalSettings) CheckLegacyPairing(ctx context.Context, dir string) (bool, error) {
	if s == nil || s.Paired() {
		return false, errSettings
	}
	return vault.CheckLegacySignalPairing(ctx, dir, s.Origin, s.Person, s.Actor)
}

func (s *SignalSettings) CheckJournal(id string) error {
	if s != nil && s.prepared != nil && s.prepared.Journal != id {
		return errors.New("paired Signal activation belongs to a different journal")
	}
	return nil
}

func (s SignalSettings) readKey(dir string) (keychain.Secret, error) {
	if s.prepared != nil {
		if s.Origin != s.prepared.Origin || s.Actor != s.prepared.ApprovalActor || s.Person != s.prepared.Person || s.Handle != s.prepared.Handle {
			return keychain.Secret{}, errSettings
		}
		return keychain.ReadPreparedSignal(dir, s.prepared.Pair(), s.binding())
	}
	return keychain.ReadRecordKey(dir, s.Origin, s.Actor)
}

func (s SignalSettings) ReadCapabilities(ctx context.Context, dir string) (approval.SignalCapabilities, error) {
	key, err := s.readKey(dir)
	if err != nil {
		return approval.SignalCapabilities{Status: approval.SignalCapabilitiesUnknown}, err
	}
	defer key.Clear()
	return approval.ReadSignalCapabilities(ctx, s.Origin, buildinfo.App, key.Authorize, nil)
}

// RecordConnection reads the bound app key anew for each outbox drain. Nothing from the run or
// the approval's PRF key is involved. Signal authorizes who may write records for the person.
func (s SignalSettings) RecordConnection(dir string) approval.ConnectRecords {
	return func(ctx context.Context) (approval.SignalIdentity, approval.RecordTransport, error) {
		who, err := s.identity()
		if err != nil {
			return who, nil, err
		}
		if err := ctx.Err(); err != nil {
			return who, nil, err
		}
		key, err := s.readKey(dir)
		if err != nil {
			return who, nil, err
		}
		records, err := approval.NewSignalRecords(s.Origin, key.Authorize)
		if err != nil {
			key.Clear()
			return who, nil, err
		}
		return who, &recordConnection{records, key}, nil
	}
}

// QuestionReader uses the same exact approval-app binding as delivery. The
// browser and the collector or assistant bindings have no part in this read.
func (s SignalSettings) QuestionReader(dir string) func(context.Context) ([]approval.OpenQuestion, error) {
	return func(ctx context.Context) ([]approval.OpenQuestion, error) {
		who, err := s.identity()
		if err != nil {
			return nil, err
		}
		if err := ctx.Err(); err != nil {
			return nil, err
		}
		key, err := s.readKey(dir)
		if err != nil {
			return nil, err
		}
		defer key.Clear()
		return approval.ReadOpenQuestions(ctx, s.Origin, who.Person, key.Authorize)
	}
}

// QuestionSender reads only the bound approval-app key and sends one verified
// answer. It is independent of the ordered journal sender.
func (s SignalSettings) QuestionSender(dir string) func(context.Context, approval.FrozenQuestionAnswer, []byte, time.Time) approval.QuestionSendResult {
	return func(ctx context.Context, answer approval.FrozenQuestionAnswer, credential []byte, at time.Time) approval.QuestionSendResult {
		if _, err := s.identity(); err != nil || ctx.Err() != nil {
			return approval.QuestionNotSent
		}
		key, err := s.readKey(dir)
		if err != nil {
			return approval.QuestionNotSent
		}
		defer key.Clear()
		return approval.PostQuestionAnswer(ctx, s.Origin, key.Authorize, answer, credential, at)
	}
}

type recordConnection struct {
	*approval.SignalRecords
	key keychain.Secret
}

// WithPlaybook uses only the pinned approval-app key, as for the question
// inbox. Signal independently checks active v2 pairing and current ownership.
func (s SignalSettings) WithPlaybook(ctx context.Context, dir string, use func(*approval.SignalPlaybook) error) error {
	if _, err := s.identity(); err != nil {
		return approval.ErrPlaybookInboxClient
	}
	if err := ctx.Err(); err != nil {
		return err
	}
	key, err := s.readKey(dir)
	if err != nil {
		return approval.ErrPlaybookInboxKey
	}
	defer key.Clear()
	client, err := approval.NewSignalPlaybook(s.Origin, s.Person, key.Authorize)
	if err != nil {
		return approval.ErrPlaybookInboxClient
	}
	defer client.Close()
	return use(client)
}

func (c *recordConnection) Close() {
	c.SignalRecords.Close()
	c.key.Clear()
}

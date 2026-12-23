package approval

import (
	"github.com/CrossTerra/beacon/internal/revieworigin"
	"github.com/CrossTerra/beacon/internal/signalpeer"
	"github.com/CrossTerra/beacon/internal/statefile"
)

// The collector's state files, IDs, canonical JSON, review origin and Signal capabilities moved out of this package
// (phase 21 slice 2). These names keep the approval code unchanged until it is removed; new code uses the new
// packages.

var (
	ErrPrivate = statefile.ErrPrivate
	ErrLocked  = statefile.ErrLocked

	Canonical           = statefile.Canonical
	CheckPrivate        = statefile.CheckPrivate
	CloseInstance       = statefile.CloseInstance
	DropHeld            = statefile.DropHeld
	FlushDirectory      = statefile.FlushDirectory
	HoldsInstance       = statefile.HoldsInstance
	IDTime              = statefile.IDTime
	NewJobID            = statefile.NewJobID
	OpenPrivate         = statefile.OpenPrivate
	PrivateDir          = statefile.PrivateDir
	SyncPrivateFile     = statefile.SyncPrivateFile
	ValidID             = statefile.ValidID
	WritePrivate        = statefile.WritePrivate
	LockInstance        = statefile.LockInstance
	LockInstanceWaiting = statefile.LockInstanceWaiting
	ParseObject         = statefile.ParseObject
	LockOffline         = statefile.LockOffline
	LockOfflineWaiting  = statefile.LockOfflineWaiting

	ValidOriginURL = revieworigin.ValidOriginURL
	ParseOrigin    = revieworigin.ParseOrigin

	CapabilitiesEgress         = signalpeer.CapabilitiesEgress
	SaveSignalPeer             = signalpeer.SaveSignalPeer
	NewBeaconBuild             = signalpeer.NewBeaconBuild
	CachedRecordedCapabilities = signalpeer.CachedRecordedCapabilities
	ReadSignalCapabilities     = signalpeer.ReadSignalCapabilities
	LoadSignalPeer             = signalpeer.LoadSignalPeer
	ErrCapabilitiesInvalid     = signalpeer.ErrCapabilitiesInvalid
	ErrCapabilitiesUnavailable = signalpeer.ErrCapabilitiesUnavailable

	capabilityPolicy = signalpeer.PolicyFrom
	syncJournal      = statefile.SyncPrivateFile
	syncParent       = statefile.SyncDirectory
)

type (
	Object       = statefile.Object
	InstanceLock = statefile.InstanceLock
	InstanceWait = statefile.InstanceWait
	OfflineLock  = statefile.OfflineLock
	Origin       = revieworigin.Origin

	BeaconBuild            = signalpeer.BeaconBuild
	CapabilityGap          = signalpeer.CapabilityGap
	CapabilityGate         = signalpeer.CapabilityGate
	CapabilityPolicy       = signalpeer.CapabilityPolicy
	CapabilityWatch        = signalpeer.CapabilityWatch
	MissingCapability      = signalpeer.MissingCapability
	PeerContracts          = signalpeer.PeerContracts
	ServerBuild            = signalpeer.ServerBuild
	SignalCapabilities     = signalpeer.SignalCapabilities
	SignalPeer             = signalpeer.SignalPeer
	SignalPeerCheckProblem = signalpeer.SignalPeerCheckProblem
	SignalPeerEntry        = signalpeer.SignalPeerEntry
)

const (
	ReviewPort  = revieworigin.ReviewPort
	LocalHost   = revieworigin.LocalHost
	LocalOrigin = revieworigin.LocalOrigin

	SignalCapabilitiesPath    = signalpeer.SignalCapabilitiesPath
	SignalCapabilityMissing   = signalpeer.SignalCapabilityMissing
	ContractsFormatMismatch   = signalpeer.ContractsFormatMismatch
	SignalCapabilitiesUnknown = signalpeer.SignalCapabilitiesUnknown
	SignalCapabilitiesInvalid = signalpeer.SignalCapabilitiesInvalid
	SignalCapabilitiesKnown   = signalpeer.SignalCapabilitiesKnown

	SignalPeerCheckUnavailable = signalpeer.SignalPeerCheckUnavailable
	SignalPeerCheckInvalid     = signalpeer.SignalPeerCheckInvalid
)

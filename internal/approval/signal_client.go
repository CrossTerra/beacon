package approval

import "github.com/CrossTerra/beacon/internal/buildinfo"

func signalAppUserAgent() string { return buildinfo.UserAgent(buildinfo.App) }

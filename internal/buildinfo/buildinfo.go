// Package buildinfo supplies Beacon's build facts from the running executable.
package buildinfo

import (
	"fmt"
	"regexp"
	"runtime/debug"
	"sync"
)

// Set by the release and source-install builders via -ldflags.
var version, commit = "dev", ""

// ContractFormat is checked against contracts/manifest.json by the contract tests.
const ContractFormat = 3

const UnknownCommit = "0000000"

var (
	VersionPattern = regexp.MustCompile(`^[A-Za-z0-9_.+-]{1,40}$`)
	CommitPattern  = regexp.MustCompile(`^[0-9a-f]{7,40}(\+modified)?$`)
)

type Build struct {
	Version string `json:"version"`
	Commit  string `json:"commit"`
	Format  int    `json:"format"`
}

func Current() Build { return current() }

var current = sync.OnceValue(func() Build {
	settings := Settings()
	c := commit
	if c == "" {
		c = settings["vcs.revision"]
		if c != "" && settings["vcs.modified"] == "true" {
			c += "+modified"
		}
	}
	return reported(version, c)
})

func Settings() map[string]string {
	settings := map[string]string{}
	if info, ok := debug.ReadBuildInfo(); ok {
		for _, s := range info.Settings {
			settings[s.Key] = s.Value
		}
	}
	return settings
}

func reported(v, c string) Build {
	if !VersionPattern.MatchString(v) {
		v = "dev"
	}
	if !CommitPattern.MatchString(c) {
		// Reserved for builds with no usable revision; not a claimed commit.
		c = UnknownCommit
	}
	return Build{v, c, ContractFormat}
}

type Role string

const (
	Collector Role = "collector"
	App       Role = "app"
	Assistant Role = "mcp"
	Reader    Role = "reader"
	Pairing   Role = "pair"
)

func UserAgent(role Role) string { return agent(role, Current()) }

func agent(role Role, b Build) string {
	return fmt.Sprintf("beacon-%s/%s (%s; contracts/%d)", role, b.Version, b.Commit, b.Format)
}

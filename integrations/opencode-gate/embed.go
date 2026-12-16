// Package opencodegate embeds the OpenCode gate plugin (DEC-111) so Beacon can write out the version it was
// built with for the work loop (DEC-112).
package opencodegate

import "embed"

// Files holds the plugin: index.js, parse.js, catch.json and package.json. Tests are not embedded.
//
//go:embed index.js parse.js catch.json package.json
var Files embed.FS

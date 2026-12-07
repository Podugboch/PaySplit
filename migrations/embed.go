// Package migrations embeds the SQL migrations so the API and worker binaries
// can run them without shipping the source tree.
package migrations

import "embed"

// FS contains every goose migration in this directory.
//
//go:embed *.sql
var FS embed.FS

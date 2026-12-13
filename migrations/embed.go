package migrations

import "embed"

// FS contains the SQL migrations so the API can migrate on startup on hosts
// that do not provide a separate release-command phase.
//
//go:embed *.sql
var FS embed.FS

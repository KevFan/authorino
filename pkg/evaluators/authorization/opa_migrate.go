package authorization

import (
	"strings"

	opaAst "github.com/open-policy-agent/opa/v1/ast"
	"github.com/open-policy-agent/opa/v1/format"
)

// TODO: Remove this file once OPA Rego v0 is no longer supported by Authorino.

const migrateTempPackage = "package authorino_migration\n"

// MigrateRegoV0ToV1 converts an inline Rego snippet (without package declaration)
// from v0 to v1 syntax using OPA's formatter. Returns the migrated snippet,
// whether the content changed, and any error.
//
// Rego v1 differences from v0:
//   - Rule bodies require the `if` keyword: `allow if { ... }`
//   - Local variable assignment uses `:=` instead of `=`
//   - `future.keywords` and `rego.v1` imports are dropped (redundant in v1)
//
// If the snippet is already v1-compatible, it is returned formatted but otherwise unchanged.
func MigrateRegoV0ToV1(snippet string) (string, bool, error) {
	src := []byte(migrateTempPackage + snippet)

	v1Opts := format.Opts{RegoVersion: opaAst.RegoV1, DropV0Imports: true}

	// Fast path: already valid v1 — just normalise formatting.
	if result, err := format.SourceWithOpts("policy.rego", src, v1Opts); err == nil {
		return stripTempPackage(string(result), snippet)
	}

	// Slow path: parse as v0, reformat as v1.
	migrated, err := format.SourceWithOpts("policy.rego", src, format.Opts{
		ParserOptions: &opaAst.ParserOptions{RegoVersion: opaAst.RegoV0},
		RegoVersion:   opaAst.RegoV1,
		DropV0Imports: true,
	})
	if err != nil {
		return snippet, false, err
	}

	return stripTempPackage(string(migrated), snippet)
}

// IsRegoV1 reports whether snippet is already valid Rego v1 syntax.
// Used to skip migration for policies that do not need it.
func IsRegoV1(snippet string) bool {
	src := migrateTempPackage + snippet
	_, err := opaAst.ParseModuleWithOpts("policy.rego", src, opaAst.ParserOptions{RegoVersion: opaAst.RegoV1})
	return err == nil
}

func stripTempPackage(formatted, original string) (string, bool, error) {
	result := strings.TrimPrefix(formatted, migrateTempPackage)
	result = strings.TrimLeft(result, "\n")
	// OPA's formatter uses tabs for indentation; replace with spaces so that
	// YAML serializers (including kubectl's) use literal block scalar style (|)
	// rather than falling back to double-quoted strings.
	result = strings.ReplaceAll(result, "\t", "  ")
	changed := strings.TrimSpace(result) != strings.TrimSpace(strings.ReplaceAll(original, "\t", "  "))
	return result, changed, nil
}

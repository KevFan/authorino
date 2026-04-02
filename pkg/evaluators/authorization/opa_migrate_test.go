package authorization

import (
	"strings"
	"testing"

	opaAst "github.com/open-policy-agent/opa/v1/ast"
	"gotest.tools/assert"
)

func TestMigrateRegoV0ToV1_AddsIfKeyword(t *testing.T) {
	v0 := `
allow {
	input.context.request.http.method == "GET"
}`

	result, changed, err := MigrateRegoV0ToV1(v0)

	assert.NilError(t, err)
	assert.Check(t, changed)
	assert.Check(t, strings.Contains(result, "allow if {"), "expected 'allow if {', got: %s", result)
}

func TestMigrateRegoV0ToV1_RewritesAssignment(t *testing.T) {
	v0 := `
method = object.get(input.context.request.http, "method", "") { true }
allow {
	method == "GET"
}`

	result, changed, err := MigrateRegoV0ToV1(v0)

	assert.NilError(t, err)
	assert.Check(t, changed)
	assert.Check(t, strings.Contains(result, "allow if {"), "expected 'allow if {', got: %s", result)
}

func TestMigrateRegoV0ToV1_AlreadyV1Unchanged(t *testing.T) {
	v1 := `allow if {
	input.context.request.http.method == "GET"
}
`

	result, changed, err := MigrateRegoV0ToV1(v1)

	assert.NilError(t, err)
	assert.Check(t, !changed)
	assert.Check(t, strings.Contains(result, "allow if {"), "got: %s", result)
}

func TestMigrateRegoV0ToV1_StripsPackageDeclaration(t *testing.T) {
	// Authorino strips package declarations before storing; this ensures
	// a snippet that still carries one is handled without leaving a duplicate.
	v0WithPkg := `package my_policy
allow {
	input.context.request.http.method == "GET"
}`

	result, _, err := MigrateRegoV0ToV1(cleanUpRegoDocument(v0WithPkg))

	assert.NilError(t, err)
	assert.Check(t, !strings.Contains(result, "package"), "result should not contain a package declaration, got: %s", result)
}

func TestMigrateRegoV0ToV1_InvalidRegoReturnsError(t *testing.T) {
	invalid := `this is not valid rego %%%`

	_, _, err := MigrateRegoV0ToV1(invalid)

	assert.Check(t, err != nil)
}

func TestMigrateRegoV0ToV1_DropsV0Imports(t *testing.T) {
	v0WithImports := `import future.keywords.if
import future.keywords.in
allow if {
	"admin" in input.auth.identity.groups
}
`

	result, _, err := MigrateRegoV0ToV1(v0WithImports)

	assert.NilError(t, err)
	assert.Check(t, !strings.Contains(result, "import future.keywords"), "v0 imports should be dropped, got: %s", result)
}

func TestIsRegoV1_ReturnsTrueForV1Syntax(t *testing.T) {
	assert.Check(t, IsRegoV1(`allow if { input.context.request.http.method == "GET" }`))
}

func TestIsRegoV1_ReturnsFalseForV0Syntax(t *testing.T) {
	assert.Check(t, !IsRegoV1(`allow { input.context.request.http.method == "GET" }`))
}

func TestIsRegoV1_ReturnsFalseForInvalidRego(t *testing.T) {
	assert.Check(t, !IsRegoV1(`this is not valid rego %%%`))
}

func TestMigrateRegoV0ToV1_ExistingInlineRegoDataMock(t *testing.T) {
	// Validates that the shared test fixture is valid v1 Rego after migration.
	result, _, err := MigrateRegoV0ToV1(opaInlineRegoDataMock)

	assert.NilError(t, err)
	assert.Check(t, strings.Contains(result, "allow if {"), "expected v1 syntax, got: %s", result)

	// Output must be parseable by the v1 parser.
	_, parseErr := opaAst.ParseModuleWithOpts("check.rego",
		migrateTempPackage+result,
		opaAst.ParserOptions{RegoVersion: opaAst.RegoV1},
	)
	assert.NilError(t, parseErr)
}

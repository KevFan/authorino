package main

import (
	"bytes"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"

	"gopkg.in/yaml.v3"
	"gotest.tools/assert"
)

const authConfigV0YAML = `apiVersion: authorino.kuadrant.io/v1beta3
kind: AuthConfig
metadata:
  name: my-api
  namespace: default
spec:
  hosts:
    - my-api.example.com
  authorization:
    my-policy:
      opa:
        rego: |
          allow {
            input.context.request.http.method == "GET"
          }
`

const authConfigV1YAML = `apiVersion: authorino.kuadrant.io/v1beta3
kind: AuthConfig
metadata:
  name: my-api
  namespace: default
spec:
  hosts:
    - my-api.example.com
  authorization:
    my-policy:
      opa:
        rego: |
          allow if {
            input.context.request.http.method == "GET"
          }
`

const authConfigListYAML = `apiVersion: v1
kind: List
items:
- apiVersion: authorino.kuadrant.io/v1beta3
  kind: AuthConfig
  metadata:
    name: my-api
    namespace: default
  spec:
    authorization:
      my-policy:
        opa:
          rego: |
            allow {
              input.context.request.http.method == "GET"
            }
`

const nonAuthConfigYAML = `apiVersion: v1
kind: ConfigMap
metadata:
  name: my-config
data:
  key: value
`

const externalOpaYAML = `apiVersion: authorino.kuadrant.io/v1beta3
kind: AuthConfig
metadata:
  name: ext-api
  namespace: default
spec:
  authorization:
    my-policy:
      opa:
        externalPolicy:
          url: http://opa-service/v1/policies/my-policy
`

func TestMigrateYAMLStream_MigratesV0ToV1(t *testing.T) {
	r := strings.NewReader(authConfigV0YAML)
	var w, errW bytes.Buffer

	migrated, err := migrateYAMLStream(r, &w, &errW)

	assert.NilError(t, err)
	assert.Check(t, migrated, "expected migration to be reported")
	assert.Check(t, strings.Contains(w.String(), "allow if"), "expected v1 syntax in output")
	assert.Check(t, strings.Contains(errW.String(), "my-policy"), "expected policy name in log")
}

func TestMigrateYAMLStream_PassesThroughV1Unchanged(t *testing.T) {
	r := strings.NewReader(authConfigV1YAML)
	var w, errW bytes.Buffer

	migrated, err := migrateYAMLStream(r, &w, &errW)

	assert.NilError(t, err)
	assert.Check(t, !migrated, "expected no migration for already-v1 policy")
	assert.Check(t, strings.Contains(w.String(), "allow if"), "expected v1 syntax preserved in output")
}

func TestMigrateYAMLStream_PassesThroughNonAuthConfig(t *testing.T) {
	r := strings.NewReader(nonAuthConfigYAML)
	var w, errW bytes.Buffer

	migrated, err := migrateYAMLStream(r, &w, &errW)

	assert.NilError(t, err)
	assert.Check(t, !migrated, "expected no migration for non-AuthConfig resource")
	assert.Check(t, strings.Contains(w.String(), "ConfigMap"), "expected original resource in output")
}

func TestMigrateYAMLStream_MultiDocumentStream(t *testing.T) {
	input := nonAuthConfigYAML + "---\n" + authConfigV0YAML + "---\n" + authConfigV1YAML
	r := strings.NewReader(input)
	var w, errW bytes.Buffer

	migrated, err := migrateYAMLStream(r, &w, &errW)

	assert.NilError(t, err)
	assert.Check(t, migrated, "expected migration to be reported")
	output := w.String()
	assert.Check(t, strings.Contains(output, "ConfigMap"), "expected ConfigMap in output")
	assert.Check(t, strings.Count(output, "allow if") == 2, "expected two v1 allow rules in output")
}

func TestMigrateYAMLStream_MigratesV0InsideKubectlList(t *testing.T) {
	r := strings.NewReader(authConfigListYAML)
	var w, errW bytes.Buffer

	migrated, err := migrateYAMLStream(r, &w, &errW)

	assert.NilError(t, err)
	assert.Check(t, migrated, "expected migration to be reported for AuthConfig inside a List")
	assert.Check(t, strings.Contains(w.String(), "allow if"), "expected v1 syntax in output")
}

func TestMigrateYAMLStream_ExternalPolicyWarned(t *testing.T) {
	r := strings.NewReader(externalOpaYAML)
	var w, errW bytes.Buffer

	migrated, err := migrateYAMLStream(r, &w, &errW)

	assert.NilError(t, err)
	assert.Check(t, !migrated, "external policy should not count as migrated")
	assert.Check(t, strings.Contains(errW.String(), "external source"), "expected warning about external source")
}

func TestMigrateAuthConfigNode_SkipsNonDocument(t *testing.T) {
	var errW bytes.Buffer
	node := &yaml.Node{Kind: yaml.MappingNode}
	result := migrateAuthConfigNode(node, &errW)
	assert.Check(t, !result)
}

func TestMigrateAuthConfigNode_SkipsNonAuthConfig(t *testing.T) {
	var errW bytes.Buffer
	var doc yaml.Node
	_ = yaml.Unmarshal([]byte(nonAuthConfigYAML), &doc)
	result := migrateAuthConfigNode(&doc, &errW)
	assert.Check(t, !result)
}

func TestMigrateRegoURLs_MigratesV0Snippet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "allow { input.context.request.http.method == \"GET\" }")
	}))
	defer srv.Close()

	var w, errW bytes.Buffer
	migrated, err := migrateRegoURLs([]string{srv.URL}, &w, &errW)

	assert.NilError(t, err)
	assert.Check(t, migrated)
	assert.Check(t, strings.Contains(w.String(), "allow if"), "expected v1 syntax in output")
	assert.Check(t, strings.Contains(errW.String(), "v0 to v1"), "expected migration log")
}

func TestMigrateRegoURLs_PassesThroughV1Snippet(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		fmt.Fprint(w, "allow if { input.context.request.http.method == \"GET\" }")
	}))
	defer srv.Close()

	var w, errW bytes.Buffer
	migrated, err := migrateRegoURLs([]string{srv.URL}, &w, &errW)

	assert.NilError(t, err)
	assert.Check(t, !migrated)
	assert.Check(t, strings.Contains(w.String(), "allow if"))
}

func TestMigrateRegoURLs_ErrorOnHTTPFailure(t *testing.T) {
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, _ *http.Request) {
		w.WriteHeader(http.StatusNotFound)
	}))
	defer srv.Close()

	var w, errW bytes.Buffer
	_, err := migrateRegoURLs([]string{srv.URL}, &w, &errW)

	assert.Check(t, err != nil, "expected error for non-200 response")
}

func TestMappingValue_ReturnsNilForMissingKey(t *testing.T) {
	node := &yaml.Node{
		Kind: yaml.MappingNode,
		Content: []*yaml.Node{
			{Kind: yaml.ScalarNode, Value: "existing"},
			{Kind: yaml.ScalarNode, Value: "value"},
		},
	}
	result := mappingValue(node, "missing")
	assert.Check(t, result == nil)
}

func TestMappingValue_ReturnsNilForNilInput(t *testing.T) {
	result := mappingValue(nil, "key")
	assert.Check(t, result == nil)
}

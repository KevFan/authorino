package main

import (
	"fmt"
	"io"
	"net/http"
	"os"

	authorization_evaluators "github.com/kuadrant/authorino/pkg/evaluators/authorization"

	"github.com/spf13/cobra"
	"gopkg.in/yaml.v3"
)

func migrateCmd() *cobra.Command {
	var check bool
	cmd := &cobra.Command{
		Use:   "migrate [url ...]",
		Short: "Migrates AuthConfig manifests or external Rego snippets with OPA Rego v0 policies to Rego v1 syntax",
		Long: `Without arguments, reads a stream of Kubernetes manifests from stdin, migrates
any inline OPA Rego v0 policies in AuthConfig resources to Rego v1 syntax, and
writes the result to stdout. Non-AuthConfig documents and already-v1 policies
pass through unchanged.

When URLs are provided as arguments, each is fetched and treated as an Authorino
inline Rego snippet (no package declaration). The migrated snippet is written to
stdout. Use this for external OPA policies referenced via externalPolicy.url in
an AuthConfig, since those snippets use Authorino's packageless format which
standard OPA tooling cannot handle directly.

Examples:
  kubectl get authconfig -A -o yaml | authorino migrate | kubectl apply -f -
  authorino migrate --check < manifests.yaml
  authorino migrate https://example.com/policy.rego`,
		Run: func(_ *cobra.Command, args []string) {
			if len(args) > 0 {
				migrated, err := migrateRegoURLs(args, os.Stdout, os.Stderr)
				if err != nil {
					fmt.Fprintf(os.Stderr, "error: %v\n", err)
					os.Exit(1)
				}
				if check && migrated {
					fmt.Fprintln(os.Stderr, "error: one or more Rego snippets contain v0 syntax that require migration to v1")
					os.Exit(1)
				}
				return
			}
			migrated, err := migrateYAMLStream(os.Stdin, os.Stdout, os.Stderr)
			if err != nil {
				fmt.Fprintf(os.Stderr, "error: %v\n", err)
				os.Exit(1)
			}
			if check && migrated {
				fmt.Fprintln(os.Stderr, "error: one or more AuthConfig resources contain OPA Rego v0 policies that require migration to v1")
				os.Exit(1)
			}
		},
	}
	cmd.Flags().BoolVar(&check, "check", false, "Exit non-zero if any migration is needed (without suppressing output)")
	return cmd
}

// TODO: Remove this command once OPA Rego v0 is no longer supported by Authorino.
// migrateRegoURLs fetches each URL, migrates the Rego snippet if needed, and writes to w.
// Returns true if any snippet was migrated.
func migrateRegoURLs(urls []string, w io.Writer, errW io.Writer) (bool, error) {
	anyMigrated := false
	for _, url := range urls {
		resp, err := http.Get(url) //nolint:noctx
		if err != nil {
			return anyMigrated, fmt.Errorf("failed to fetch %s: %w", url, err)
		}
		body, err := io.ReadAll(resp.Body)
		resp.Body.Close()
		if err != nil {
			return anyMigrated, fmt.Errorf("failed to read response from %s: %w", url, err)
		}
		if resp.StatusCode != http.StatusOK {
			return anyMigrated, fmt.Errorf("unexpected status %d fetching %s", resp.StatusCode, url)
		}

		snippet := string(body)
		if authorization_evaluators.IsRegoV1(snippet) {
			fmt.Fprint(w, snippet)
			continue
		}

		migrated, changed, err := authorization_evaluators.MigrateRegoV0ToV1(snippet)
		if err != nil {
			return anyMigrated, fmt.Errorf("failed to migrate %s: %w", url, err)
		}
		fmt.Fprint(w, migrated)
		if changed {
			anyMigrated = true
			fmt.Fprintf(errW, "migrated: %s updated from Rego v0 to v1 syntax\n", url)
		}
	}
	return anyMigrated, nil
}

// TODO: Remove this function once OPA Rego v0 is no longer supported by Authorino.
// migrateYAMLStream reads a YAML document stream from r, migrates any inline OPA Rego v0
// policies in AuthConfig resources to v1 syntax, and writes the result to w.
// Warnings about external policies are written to errW.
// It returns true if any policy was migrated.
//
// This uses YAML node-level manipulation (gopkg.in/yaml.v3) rather than unmarshalling
// into api.AuthConfig structs and back, deliberately to preserve YAML formatting — comments,
// key ordering, and blank lines — in the output. Unmarshalling and re-marshalling through
// Go structs would lose all of this, which matters when users run this against source
// manifests stored in version control.
func migrateYAMLStream(r io.Reader, w io.Writer, errW io.Writer) (bool, error) {
	decoder := yaml.NewDecoder(r)

	var docs []*yaml.Node
	for {
		var doc yaml.Node
		if err := decoder.Decode(&doc); err != nil {
			if err == io.EOF {
				break
			}
			return false, fmt.Errorf("failed to decode YAML: %w", err)
		}
		docs = append(docs, &doc)
	}

	anyMigrated := false
	for _, doc := range docs {
		if migrateAuthConfigNode(doc, errW) {
			anyMigrated = true
		}
	}

	encoder := yaml.NewEncoder(w)
	encoder.SetIndent(2)
	defer encoder.Close()

	for _, doc := range docs {
		if err := encoder.Encode(doc); err != nil {
			return anyMigrated, fmt.Errorf("failed to encode YAML: %w", err)
		}
	}

	return anyMigrated, nil
}

// migrateAuthConfigNode checks if doc is an AuthConfig resource (or a List containing
// AuthConfig items) and migrates any inline OPA Rego v0 policies to v1 in-place.
// Returns true if any policy was migrated.
func migrateAuthConfigNode(doc *yaml.Node, errW io.Writer) bool {
	if doc.Kind != yaml.DocumentNode || len(doc.Content) == 0 {
		return false
	}
	root := doc.Content[0]
	if root.Kind != yaml.MappingNode {
		return false
	}

	kindNode := mappingValue(root, "kind")
	if kindNode == nil {
		return false
	}

	// Handle kubectl's List output: descend into each item and migrate recursively.
	if kindNode.Value == "List" {
		itemsNode := mappingValue(root, "items")
		if itemsNode == nil || itemsNode.Kind != yaml.SequenceNode {
			return false
		}
		anyMigrated := false
		for _, item := range itemsNode.Content {
			if migrateAuthConfigMapping(item, errW) {
				anyMigrated = true
			}
		}
		return anyMigrated
	}

	if kindNode.Value != "AuthConfig" {
		return false
	}

	return migrateAuthConfigMapping(root, errW)
}

func migrateAuthConfigMapping(root *yaml.Node, errW io.Writer) bool {
	if root.Kind != yaml.MappingNode {
		return false
	}

	kindNode := mappingValue(root, "kind")
	if kindNode == nil || kindNode.Value != "AuthConfig" {
		return false
	}

	authorizationNode := mappingValue(mappingValue(root, "spec"), "authorization")
	if authorizationNode == nil || authorizationNode.Kind != yaml.MappingNode {
		return false
	}

	nameNode := mappingValue(root, "metadata")
	resourceName := ""
	if nameNode != nil {
		ns := mappingValue(nameNode, "namespace")
		name := mappingValue(nameNode, "name")
		if ns != nil && name != nil {
			resourceName = ns.Value + "/" + name.Value
		} else if name != nil {
			resourceName = name.Value
		}
	}

	anyMigrated := false
	// authorization is a mapping of policyName → policySpec
	for i := 0; i+1 < len(authorizationNode.Content); i += 2 {
		policyName := authorizationNode.Content[i].Value
		policyNode := authorizationNode.Content[i+1]
		if policyNode.Kind != yaml.MappingNode {
			continue
		}

		opaNode := mappingValue(policyNode, "opa")
		if opaNode == nil || opaNode.Kind != yaml.MappingNode {
			continue
		}

		if mappingValue(opaNode, "externalPolicy") != nil {
			fmt.Fprintf(errW, "warning: %s: policy %q uses an external source; manual migration to Rego v1 syntax may be required\n", resourceName, policyName)
			continue
		}

		regoNode := mappingValue(opaNode, "rego")
		if regoNode == nil {
			continue
		}

		if authorization_evaluators.IsRegoV1(regoNode.Value) {
			continue
		}

		migrated, changed, err := authorization_evaluators.MigrateRegoV0ToV1(regoNode.Value)
		if err != nil {
			fmt.Fprintf(errW, "warning: %s: failed to migrate policy %q: %v\n", resourceName, policyName, err)
			continue
		}
		if changed {
			regoNode.Value = migrated
			regoNode.Style = yaml.LiteralStyle
			anyMigrated = true
			fmt.Fprintf(errW, "migrated: %s: policy %q updated from Rego v0 to v1 syntax\n", resourceName, policyName)
		}
	}
	return anyMigrated
}

// mappingValue returns the value node for key in a YAML mapping node, or nil if not found.
func mappingValue(mapping *yaml.Node, key string) *yaml.Node {
	if mapping == nil || mapping.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(mapping.Content); i += 2 {
		if mapping.Content[i].Value == key {
			return mapping.Content[i+1]
		}
	}
	return nil
}

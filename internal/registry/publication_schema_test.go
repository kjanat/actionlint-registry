package registry

import (
	"bytes"
	"encoding/json"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/go-quickjs/go-quickjs/jsregexp"
	"github.com/google/go-github/v93/github"
	"github.com/santhosh-tekuri/jsonschema/v6"
	"registry.actionlint.kjanat.dev/internal/artifact"
)

type publicationSchemaPattern struct {
	pattern *jsregexp.Regexp
	t       *testing.T
}

func (p publicationSchemaPattern) String() string { return p.pattern.String() }

func (p publicationSchemaPattern) MatchString(value string) bool {
	p.t.Helper()
	matched, err := p.pattern.MatchString(value)
	if err != nil {
		p.t.Fatal(err)
	}
	return matched
}

func publicationSchemaCompiler(t *testing.T) *jsonschema.Compiler {
	t.Helper()
	compiler := jsonschema.NewCompiler()
	compiler.UseLoader(nil)
	compiler.UseRegexpEngine(func(pattern string) (jsonschema.Regexp, error) {
		compiled, err := jsregexp.Compile(pattern, "u")
		if err != nil {
			return nil, err
		}
		return publicationSchemaPattern{compiled, t}, nil
	})
	return compiler
}

func compilePublicationSchema(t *testing.T, name string) *jsonschema.Schema {
	t.Helper()
	compiler := publicationSchemaCompiler(t)
	paths, err := filepath.Glob("../../schemas/*.schema.json")
	if err != nil {
		t.Fatal(err)
	}
	for _, path := range paths {
		data, err := os.ReadFile(path)
		if err != nil {
			t.Fatal(err)
		}
		document, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
		if err != nil {
			t.Fatal(err)
		}
		if err := compiler.AddResource("https://plugins.actionlint.kjanat.dev/schemas/"+filepath.Base(path), document); err != nil {
			t.Fatal(err)
		}
	}
	schema, err := compiler.Compile("https://plugins.actionlint.kjanat.dev/schemas/" + name)
	if err != nil {
		t.Fatal(err)
	}
	return schema
}

func TestPublicationReceiptSchemaRejectsInvalidDefaultBranchValues(t *testing.T) {
	schema := compilePublicationSchema(t, "receipt.schema.json")
	data, err := json.Marshal(defaultBranchReceipt())
	if err != nil {
		t.Fatal(err)
	}
	var document map[string]any
	if err := json.Unmarshal(data, &document); err != nil {
		t.Fatal(err)
	}
	identity := document["identity"].(map[string]any)
	for _, value := range []any{"", strings.Repeat("a", 513), nil, 12} {
		identity["default_branch"] = value
		if err := schema.Validate(document); err == nil {
			t.Errorf("accepted invalid default_branch value: %v", value)
		}
	}
	identity["default_branch"] = "release/current"
	identity["unrelated"] = true
	if err := schema.Validate(document); err == nil {
		t.Fatal("accepted an unrelated identity property")
	}
}

func TestPublicationSchemasAcceptTagAndDefaultBranchReceiptsAndVersionRecords(t *testing.T) {
	receiptSchema := compilePublicationSchema(t, "receipt.schema.json")
	versionSchema := compilePublicationSchema(t, "version.schema.json")
	for name, receipt := range map[string]Receipt{"tag": sampleReceipt(), "default branch": defaultBranchReceipt()} {
		t.Run(name, func(t *testing.T) {
			data, err := json.Marshal(receipt)
			if err != nil {
				t.Fatal(err)
			}
			document, err := jsonschema.UnmarshalJSON(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			if err := receiptSchema.Validate(document); err != nil {
				t.Errorf("receipt schema: %v", err)
			}
			service := Service{Providers: map[string]ReleaseProvider{"github": fixtureGitHub(t, func(*github.RepositoryRelease) {})}, Inspect: artifact.Inspect}
			index := EmptyIndex()
			if _, err := service.Admit(t.Context(), &index, receipt); err != nil {
				t.Fatal(err)
			}
			store := Store{Directory: filepath.Join(t.TempDir(), "plugins")}
			if err := store.Merge(index); err != nil {
				t.Fatal(err)
			}
			paths, err := filepath.Glob(filepath.Join(store.Directory, "*", "versions", "*.json"))
			if err != nil || len(paths) != 1 {
				t.Fatalf("version records: %v, %v", paths, err)
			}
			data, err = os.ReadFile(paths[0])
			if err != nil {
				t.Fatal(err)
			}
			document, err = jsonschema.UnmarshalJSON(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			if err := versionSchema.Validate(document); err != nil {
				t.Errorf("published version schema: %v", err)
			}
			output := filepath.Join(t.TempDir(), "export")
			if err := Export(index, output, nil, nil); err != nil {
				t.Fatal(err)
			}
			relative, err := filepath.Rel(store.Directory, paths[0])
			if err != nil {
				t.Fatal(err)
			}
			data, err = os.ReadFile(filepath.Join(output, "plugins", relative))
			if err != nil {
				t.Fatal(err)
			}
			document, err = jsonschema.UnmarshalJSON(bytes.NewReader(data))
			if err != nil {
				t.Fatal(err)
			}
			if err := versionSchema.Validate(document); err != nil {
				t.Errorf("exported version schema: %v", err)
			}
			bundle, err := os.ReadFile(filepath.Join(output, "schemas", "registry.schema.json"))
			if err != nil {
				t.Fatal(err)
			}
			bundleDocument, err := jsonschema.UnmarshalJSON(bytes.NewReader(bundle))
			if err != nil {
				t.Fatal(err)
			}
			compiler := publicationSchemaCompiler(t)
			const bundleURL = "https://plugins.actionlint.kjanat.dev/schemas/registry.schema.json"
			if err := compiler.AddResource(bundleURL, bundleDocument); err != nil {
				t.Fatal(err)
			}
			bundledVersionSchema, err := compiler.Compile(bundleURL + "#/$defs/version")
			if err != nil {
				t.Fatal(err)
			}
			if err := bundledVersionSchema.Validate(document); err != nil {
				t.Errorf("bundled version schema: %v", err)
			}
		})
	}
}

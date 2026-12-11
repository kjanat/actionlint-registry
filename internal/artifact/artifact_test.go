package artifact

import (
	"bytes"
	"compress/gzip"
	"crypto/sha256"
	"encoding/hex"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func leb(value int) []byte {
	var result []byte
	for {
		b := byte(value & 127)
		value >>= 7
		if value != 0 {
			b |= 128
		}
		result = append(result, b)
		if value == 0 {
			return result
		}
	}
}

func custom(name string, data []byte) []byte {
	section := append(leb(len(name)), []byte(name)...)
	section = append(section, data...)
	result := append([]byte{0}, leb(len(section))...)
	return append(result, section...)
}

func declarationJSON(kind string) []byte {
	contract := `"abi_version":999,"transport":"wasm-core-json"`
	if kind == "component" {
		contract = `"transport":"wasm-component","interface":"example:future/analyzer@9.0.0","wit_sha256":"` + strings.Repeat("a", 64) + `"`
	}
	return []byte(`{"metadata_version":1,"id":"example","name":"Example","description":"A plugin","license":"MIT","repository":"https://github.com/owner/plugin","plugin_version":"1.0.0",` + contract + `,"descriptor":{"requires":{"future":"shape"}},"future":{"number":9007199254740993,"descriptor":{"new-fact":true}}}`)
}

func wasm(kind string, data []byte) []byte {
	header := []byte{0, 97, 115, 109, 1, 0, 0, 0}
	if kind == "component" {
		header = []byte{0, 97, 115, 109, 13, 0, 1, 0}
	}
	return append(header, custom("actionlint.plugin", data)...)
}

func inspectBytes(t *testing.T, data []byte) (Declaration, error) {
	t.Helper()
	path := filepath.Join(t.TempDir(), "plugin.wasm")
	if err := os.WriteFile(path, data, 0o600); err != nil {
		t.Fatal(err)
	}
	return Inspect(t.Context(), path)
}

func TestAdmissionRequiresWITChecksumField(t *testing.T) {
	current := declarationJSON("component")
	result, err := inspectBytes(t, wasm("component", current))
	if err != nil {
		t.Fatal(err)
	}
	if !bytes.Equal(result.Metadata, current) || result.Contract != "example:future/analyzer@9.0.0#sha256="+strings.Repeat("a", 64) {
		t.Fatalf("changed released metadata or WIT identity: %+v", result)
	}
	if err := result.Validate(); err != nil {
		t.Fatal(err)
	}
	legacy := bytes.ReplaceAll(current, []byte("wit_sha256"), []byte("contract_sha256"))
	both := bytes.ReplaceAll(current, []byte(`"wit_sha256":`), []byte(`"contract_sha256":"`+strings.Repeat("a", 64)+`","wit_sha256":`))
	for _, metadata := range [][]byte{legacy, both} {
		if _, err := inspectBytes(t, wasm("component", metadata)); err == nil {
			t.Fatalf("admitted contract_sha256: %s", metadata)
		}
	}
}

func TestAcceptedLegacyRecordsRemainValid(t *testing.T) {
	legacy := bytes.ReplaceAll(declarationJSON("component"), []byte("wit_sha256"), []byte("contract_sha256"))
	record := Declaration{Kind: "component", SHA256: strings.Repeat("d", 64), PluginID: "example", PluginVersion: "1.0.0", Repository: "https://github.com/owner/plugin", Contract: "example:future/analyzer@9.0.0#sha256=" + strings.Repeat("a", 64), Metadata: legacy}
	if err := record.Validate(); err != nil {
		t.Fatal(err)
	}
	record.Metadata = bytes.ReplaceAll(declarationJSON("component"), []byte(`"wit_sha256":`), []byte(`"contract_sha256":"`+strings.Repeat("a", 64)+`","wit_sha256":`))
	if err := record.Validate(); err == nil {
		t.Fatal("accepted a record declaring both checksum fields")
	}
}

func TestUnknownContractsRemainDeclarations(t *testing.T) {
	for _, kind := range []string{"core", "component"} {
		t.Run(kind, func(t *testing.T) {
			metadata := declarationJSON(kind)
			raw := wasm(kind, metadata)
			result, err := inspectBytes(t, raw)
			if err != nil {
				t.Fatal(err)
			}
			digest := sha256.Sum256(raw)
			if result.Kind != kind || result.SHA256 != hex.EncodeToString(digest[:]) || !bytes.Equal(result.Metadata, metadata) {
				t.Fatalf("lost declaration: %+v", result)
			}
			if err = result.Validate(); err != nil {
				t.Fatal(err)
			}
			if !strings.Contains(string(result.Metadata), "9007199254740993") {
				t.Fatal("unknown numeric data lost")
			}
			var compressed bytes.Buffer
			writer := gzip.NewWriter(&compressed)
			if _, err = writer.Write(raw); err != nil {
				t.Fatal(err)
			}
			if err = writer.Close(); err != nil {
				t.Fatal(err)
			}
			result, err = inspectBytes(t, compressed.Bytes())
			if err != nil {
				t.Fatal(err)
			}
			digest = sha256.Sum256(compressed.Bytes())
			if result.SHA256 != hex.EncodeToString(digest[:]) {
				t.Fatal("checksum did not bind distributed bytes")
			}
		})
	}
}

func TestMalformedDeclarationsRejected(t *testing.T) {
	valid := wasm("core", declarationJSON("core"))
	for name, data := range map[string][]byte{
		"header":             []byte("not wasm"),
		"missing":            {0, 97, 115, 109, 1, 0, 0, 0},
		"duplicate":          append(bytes.Clone(valid), custom("actionlint.plugin", declarationJSON("core"))...),
		"truncated":          valid[:len(valid)-1],
		"overflow":           {0, 97, 115, 109, 1, 0, 0, 0, 0, 255, 255, 255, 255, 16},
		"utf8":               wasm("core", []byte{255}),
		"duplicate-key":      wasm("core", bytes.Replace(declarationJSON("core"), []byte(`"metadata_version":1`), []byte(`"metadata_version":1,"metadata_version":1`), 1)),
		"oversized-metadata": wasm("core", bytes.Repeat([]byte(" "), MaxMetadata+1)),
		"invalid-gzip":       {31, 139, 0},
		"empty":              wasm("core", nil),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := inspectBytes(t, data); err == nil {
				t.Fatal("malformed declaration accepted")
			}
		})
	}
}

func TestExistingIdentityGrammarPreserved(t *testing.T) {
	for _, id := range []string{"vendor/plugin", ".example", "-example", "_example"} {
		metadata := bytes.Replace(declarationJSON("core"), []byte(`"id":"example"`), []byte(`"id":"`+id+`"`), 1)
		result, err := inspectBytes(t, wasm("core", metadata))
		if err != nil || result.PluginID != id {
			t.Fatalf("existing identity rejected: %s, %v", id, err)
		}
	}
}

func TestMetadataAllowsCaseVariantExtensions(t *testing.T) {
	for name, extension := range map[string]string{
		"typed extensions":  `"Name":{"future":"extension"},"Description":["future"],"License":{"id":"future"}`,
		"string extensions": `"Name":"Future name","Description":"Future description","License":"Future license"`,
	} {
		t.Run(name, func(t *testing.T) {
			metadata := []byte(strings.TrimSuffix(string(declarationJSON("component")), "}") + "," + extension + "}")
			result, err := inspectBytes(t, wasm("component", metadata))
			if err != nil {
				t.Fatal(err)
			}
			if err := result.Validate(); err != nil {
				t.Fatalf("admission rejected case-variant extension fields: %v", err)
			}
			if !bytes.Equal(result.Metadata, metadata) {
				t.Fatal("extension metadata changed")
			}
		})
	}
}

func TestProcessDiscoveryFraming(t *testing.T) {
	metadata := bytes.Replace(declarationJSON("core"), []byte("wasm-core-json"), []byte("process"), 1)
	valid := []byte(`{"schema_version":1,"id":"example","version":"1.0.0","transport":"process","metadata":` + string(metadata) + `,"future_runtime":{"extension":true}}`)
	declaration, err := inspectBytes(t, valid)
	if err != nil || declaration.Kind != "manifest" || declaration.Contract != "process/1" || !bytes.Equal(declaration.Metadata, metadata) {
		t.Fatal("process discovery lost", declaration, err)
	}
	for name, data := range map[string][]byte{
		"root-id":          bytes.Replace(valid, []byte(`"id":"example"`), []byte(`"id":"forged"`), 1),
		"root-version":     bytes.Replace(valid, []byte(`"version":"1.0.0"`), []byte(`"version":"2.0.0"`), 1),
		"schema":           bytes.Replace(valid, []byte(`"schema_version":1`), []byte(`"schema_version":2`), 1),
		"transport":        bytes.Replace(valid, []byte(`"transport":"process"`), []byte(`"transport":"embedded"`), 1),
		"duplicate":        bytes.Replace(valid, []byte(`"schema_version":1`), []byte(`"schema_version":1,"schema_version":1`), 1),
		"missing-metadata": []byte(`{"schema_version":1,"id":"example","version":"1.0.0","transport":"process"}`),
	} {
		t.Run(name, func(t *testing.T) {
			if _, err := inspectBytes(t, data); err == nil {
				t.Fatal("invalid process discovery accepted")
			}
		})
	}
}

func TestEmbeddedProcessProgramRemainsDiscoveryData(t *testing.T) {
	metadata := bytes.Replace(declarationJSON("core"), []byte("wasm-core-json"), []byte("process"), 1)
	data := []byte(`{"schema_version":1,"id":"example","version":"1.0.0","transport":"process","role":"document","requires":["source"],"metadata":` + string(metadata) + `,"process":{"entry":"node","args":["{program-file}"],"program":{"filename":"actionlint.mjs","inline":"throw new Error('inspection must never execute this program');"}}}`)
	declaration, err := inspectBytes(t, data)
	if err != nil || declaration.Kind != "manifest" || declaration.Contract != "process/1" {
		t.Fatal("embedded source changed discovery admission", declaration, err)
	}
	sum := sha256.Sum256(data)
	if declaration.SHA256 != hex.EncodeToString(sum[:]) {
		t.Fatal("embedded program not bound by package digest")
	}
}

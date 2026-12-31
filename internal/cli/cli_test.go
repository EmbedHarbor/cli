package cli

import (
	"bytes"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
)

const ws = "10000000-0000-4000-8000-000000000001"
const prod = "20000000-0000-4000-8000-000000000002"
const asset = "30000000-0000-4000-8000-000000000003"

var fakeKey = "eh_" + strings.Repeat("q", 43)

type roundTrip func(*http.Request) (*http.Response, error)

func (r roundTrip) RoundTrip(req *http.Request) (*http.Response, error) { return r(req) }

func config() map[string]string {
	return map[string]string{"EMBEDHARBOR_API_KEY": fakeKey, "EMBEDHARBOR_WORKSPACE_ID": ws, "EMBEDHARBOR_PRODUCT_ID": prod}
}
func runTest(t *testing.T, m map[string]string, tr http.RoundTripper, code int, args ...string) (string, string) {
	t.Helper()
	var out, stderr bytes.Buffer
	if tr == nil {
		tr = roundTrip(func(*http.Request) (*http.Response, error) { t.Fatal("unexpected request"); return nil, nil })
	}
	got := run(args, func(k string) string { return m[k] }, &out, &stderr, tr)
	all := out.String() + stderr.String()
	if strings.Contains(all, fakeKey) || strings.Contains(all, "server-private") || strings.Contains(all, "PRIVATE KEY") {
		t.Fatal("private content in CLI output")
	}
	if got != code {
		t.Fatalf("exit %d, expected %d. diagnostics: %s", got, code, stderr.String())
	}
	return out.String(), stderr.String()
}
func localFile(t *testing.T, name, body string) string {
	t.Helper()
	path := filepath.Join(t.TempDir(), name)
	if err := os.WriteFile(path, []byte(body), 0600); err != nil {
		t.Fatal(err)
	}
	return path
}
func reply(status int, body string) *http.Response {
	return &http.Response{StatusCode: status, Header: http.Header{"Content-Type": []string{"application/json"}}, Body: io.NopCloser(strings.NewReader(body))}
}
func TestLocalCommands(t *testing.T) {
	for _, arg := range []string{"--help", "version"} {
		runTest(t, nil, nil, 0, arg)
	}
	runTest(t, nil, nil, 0, "ci", "upload", "--help")
	runTest(t, nil, nil, 2, "auth", "status")
	runTest(t, config(), nil, 2, "auth", "status", "--api-key", fakeKey)
	runTest(t, config(), nil, 2, "products", "get", "--product", "../../keys")
	for _, base := range []string{"http://example.invalid", "https://user@example.invalid", "https://example.invalid/path", "https://example.invalid?x=y", "https://example.invalid#x"} {
		m := config()
		m["EMBEDHARBOR_URL"] = base
		runTest(t, m, nil, 2, "auth", "status")
	}
}

func TestAuthAndPrivateFile(t *testing.T) {
	m := config()
	path := localFile(t, "key", fakeKey+"\n")
	m["EMBEDHARBOR_API_KEY_FILE"] = path
	runTest(t, m, nil, 2, "auth", "status")
	delete(m, "EMBEDHARBOR_API_KEY")
	tr := roundTrip(func(req *http.Request) (*http.Response, error) {
		if req.URL.String() != origin+"/api/v1/workspace/cli/context" || req.Header.Get("Authorization") != "Bearer "+fakeKey ||
			req.Header.Get("X-Workspace-Id") != ws || req.Header.Get("Cookie") != "" {
			t.Fatal("wrong credential or context")
		}
		return reply(200, fmt.Sprintf(`{"tenantId":%q,"workspaceId":%q,"extra":"server-private"}`, prod, ws)), nil
	})
	out, _ := runTest(t, m, tr, 0, "auth", "status", "--json")
	if !strings.Contains(out, ws) {
		t.Fatal("missing workspace")
	}
	if runtime.GOOS != "windows" {
		if err := os.Chmod(path, 0644); err != nil {
			t.Fatal(err)
		}
		runTest(t, m, nil, 2, "auth", "status")
	}
}

func TestTLSRedirectAndDiagnostics(t *testing.T) {
	var requests int
	s := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		requests++
		http.Redirect(w, r, "/another", http.StatusTemporaryRedirect)
	}))
	defer s.Close()
	m := config()
	m["EMBEDHARBOR_URL"] = s.URL
	_, e := runTest(t, m, s.Client().Transport, 1, "auth", "status")
	if requests != 1 || !strings.Contains(e, "redirect refused") {
		t.Fatal("followed redirect")
	}
	for _, code := range []int{401, 403, 409, 413, 422, 429, 503} {
		tr := roundTrip(func(*http.Request) (*http.Response, error) {
			return reply(code, fmt.Sprintf(`{"code":"SAFE_CODE","message":"server-private %s"}`, fakeKey)), nil
		})
		_, err := runTest(t, config(), tr, 1, "products", "list")
		if !strings.Contains(err, "SAFE_CODE") {
			t.Fatal("missing error code")
		}
	}
}

func TestProductProjection(t *testing.T) {
	for _, cmd := range []string{"list", "get"} {
		tr := roundTrip(func(req *http.Request) (*http.Response, error) {
			obj := fmt.Sprintf(`{"id":%q,"profile":{"name":"Relay\u001b%s","version":"1","address":"server-private"},"sboms":["server-private"]}`, prod, fakeKey)
			if cmd == "list" {
				obj = "[" + obj + "]"
			}
			return reply(200, obj), nil
		})
		out, _ := runTest(t, config(), tr, 0, "products", cmd, "--json")
		if !strings.Contains(out, "Relay") || strings.Contains(out, "u001b") || strings.Contains(out, "sboms") {
			t.Fatal("unsafe projection")
		}
	}
}

func TestCIPartialRetryAndReceipt(t *testing.T) {
	const doc = "{\"bomFormat\":\"CycloneDX\"}\r\n"
	fw := localFile(t, "relay.bin", "firmware-bytes")
	bom := localFile(t, "bom.json", doc)
	args := []string{"ci", "upload", "--firmware", fw, "--sbom", bom, "--version", "1.3", "--target", "rev-a", "--json"}
	var ops []string
	tr := roundTrip(func(req *http.Request) (*http.Response, error) {
		if req.Method != "POST" || req.Header.Get("X-Requested-With") != "EmbedHarbor" || req.Header.Get("X-Workspace-Id") != ws ||
			req.Header.Get("Authorization") != "Bearer "+fakeKey {
			t.Fatal("headers")
		}
		kind := "firmware"
		if len(ops)%2 == 1 {
			kind = "sbom"
		}
		if req.URL.Path != "/api/v1/workspace/products/"+prod+"/ci/"+kind {
			t.Fatal("route")
		}
		op := req.Header.Get("Idempotency-Key")
		if !uuid.MatchString(op) {
			t.Fatal("operation ID")
		}
		ops = append(ops, op)
		if kind == "firmware" {
			file, header, err := req.FormFile("file")
			if err != nil {
				t.Fatal(err)
			}
			b, _ := io.ReadAll(file)
			file.Close()
			if string(b) != "firmware-bytes" || header.Filename != "relay.bin" || req.FormValue("hardwareTarget") != "rev-a" ||
				req.FormValue("firmwareVersion") != "1.3" || req.FormValue("environment") != "" {
				t.Fatal("multipart")
			}
		} else {
			var body map[string]string
			if json.NewDecoder(req.Body).Decode(&body) != nil || body["content"] != doc || body["firmware"] != "relay.bin" ||
				body["firmwareType"] != "application" || body["category"] != "FIRMWARE" {
				t.Fatal("SBOM envelope")
			}
			if len(ops) == 2 {
				return reply(422, `{"message":"server-private"}`), nil
			}
		}
		r := receipt{ws, prod, asset, 1, "TEST", kind, req.Header.Get("X-Content-SHA256"), op}
		if len(ops) == 5 {
			r.Environment = "PROD"
		}
		b, _ := json.Marshal(r)
		return reply(201, string(b)), nil
	})
	first, _ := runTest(t, config(), tr, 1, args...)
	var report uploadResult
	if json.Unmarshal([]byte(first), &report) != nil || len(report.Completed) != 1 || report.Failed != "sbom" {
		t.Fatal("lost partial receipt")
	}
	runTest(t, config(), tr, 0, args...)
	if ops[0] != ops[2] || ops[1] != ops[3] || ops[0] == ops[1] {
		t.Fatal("unstable idempotency keys")
	}
	_, err := runTest(t, config(), tr, 1, args...)
	if len(ops) != 5 || !strings.Contains(err, "mismatch") {
		t.Fatal("accepted an unverified response")
	}
}

func TestNoWritesOnPreflightFailure(t *testing.T) {
	fw := localFile(t, "app.bin", "abc")
	for _, bad := range []string{"", string([]byte{255}), "-----BEGIN PRIVATE KEY-----", fakeKey} {
		runTest(t, config(), nil, 1, "ci", "upload", "--firmware", fw, "--sbom", localFile(t, "bom.json", bad), "--version", "1", "--target", "r")
	}
	m := config()
	delete(m, "EMBEDHARBOR_WORKSPACE_ID")
	runTest(t, m, nil, 2, "firmware", "upload", "--file", fw, "--version", "1", "--target", "r")
	runTest(t, config(), nil, 2, "sbom", "upload", "--file", fw, "--version", "1", "--name", "app", "--environment", "PROD")
	if err := os.Truncate(fw, (20<<20)+1); err != nil {
		t.Fatal(err)
	}
	runTest(t, config(), nil, 1, "firmware", "upload", "--file", fw, "--version", "1", "--target", "r")
}

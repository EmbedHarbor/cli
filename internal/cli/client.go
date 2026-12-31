package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"runtime"
	"strings"
	"time"
)

const origin = "https://app.embedharbor.com"

var uuid = regexp.MustCompile("^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$")
var keyPattern = regexp.MustCompile("^eh_[A-Za-z0-9_-]{43}$")
var errorCode = regexp.MustCompile("^[A-Z][A-Z0-9_]{1,80}$")

type env func(string) string
type client struct {
	base, workspace, key string
	http                 *http.Client
}

func readKey(get env) (string, error) {
	key, path := get("EMBEDHARBOR_API_KEY"), get("EMBEDHARBOR_API_KEY_FILE")
	if path != "" {
		if key != "" {
			return "", errors.New("set only one API key source")
		}
		msg := errors.New("use a private regular API key file (mode 0600 or 0400)")
		before, err := os.Lstat(path)
		if err != nil || !before.Mode().IsRegular() {
			return "", msg
		}
		f, err := os.Open(path)
		if err != nil {
			return "", msg
		}
		defer f.Close()
		info, err := f.Stat()
		if err != nil || !os.SameFile(before, info) || !info.Mode().IsRegular() ||
			(runtime.GOOS != "windows" && info.Mode().Perm() != 0400 && info.Mode().Perm() != 0600) {
			return "", msg
		}
		raw, err := io.ReadAll(io.LimitReader(f, 128))
		if err != nil || len(raw) >= 128 {
			return "", msg
		}
		key = strings.TrimSuffix(strings.TrimSuffix(string(raw), "\n"), "\r")
	}
	if !keyPattern.MatchString(key) {
		return "", errors.New("set EMBEDHARBOR_API_KEY or EMBEDHARBOR_API_KEY_FILE using Settings > Access")
	}
	return key, nil
}

func newClient(get env, workspace string, transport http.RoundTripper) (*client, error) {
	base := get("EMBEDHARBOR_URL")
	if base == "" {
		base = origin
	}
	u, err := url.Parse(base)
	if err != nil || u.Scheme != "https" || u.Hostname() == "" || u.User != nil || u.Opaque != "" ||
		(u.Path != "" && u.Path != "/") || u.RawPath != "" || strings.ContainsAny(base, "?#") {
		return nil, errors.New("EMBEDHARBOR_URL must be a trusted HTTPS origin with no path, credentials, query or fragment")
	}
	key, err := readKey(get)
	if err != nil {
		return nil, err
	}
	return &client{base: "https://" + u.Host + "/api/v1/workspace", workspace: workspace, key: key,
		http: &http.Client{Timeout: 3 * time.Minute, Transport: transport,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}}, nil
}

// Do not forward error bodies or transport errors to terminals or CI logs.
func statusError(res *http.Response) error {
	var detail struct{ Code, RequestID string }
	json.NewDecoder(io.LimitReader(res.Body, 8192)).Decode(&detail)
	hints := map[int]string{
		400: "check the submitted fields", 401: "check the key or its revocation status",
		403: "check organization, workspace, plan and signing policy",
		404: "check product ID and server version", 409: "review conflicting or stale input",
		413: "file or request is too large", 422: "check the file, digest and metadata",
		429: "check usage limits before retrying", 503: "service temporarily unavailable",
	}
	msg := fmt.Sprintf("HTTP %d", res.StatusCode)
	if res.StatusCode >= 300 && res.StatusCode < 400 {
		return errors.New(msg + " redirect refused")
	}
	if errorCode.MatchString(detail.Code) {
		msg += " " + detail.Code
	}
	if hint := hints[res.StatusCode]; hint != "" {
		msg += " " + hint
	}
	if uuid.MatchString(detail.RequestID) {
		msg += " (request " + detail.RequestID + ")"
	}
	return errors.New(msg)
}

func (c *client) request(path string, upload *payload, out any) error {
	var body io.Reader
	method, want := "GET", http.StatusOK
	if upload != nil {
		method, want, body = "POST", http.StatusCreated, bytes.NewReader(upload.body)
	}
	req, err := http.NewRequest(method, c.base+path, body)
	if err != nil {
		return errors.New("invalid API request")
	}
	req.Header.Set("Authorization", "Bearer "+c.key)
	req.Header.Set("User-Agent", "embedharbor-cli/"+version)
	req.Header.Set("Accept", "application/json")
	req.Header.Set("X-Requested-With", "EmbedHarbor")
	if c.workspace != "" {
		req.Header.Set("X-Workspace-Id", c.workspace)
	}
	if upload != nil {
		req.Header.Set("Idempotency-Key", upload.operation)
		req.Header.Set("Content-Type", upload.contentType)
		req.Header.Set("X-Content-SHA256", upload.digest)
	}
	res, err := c.http.Do(req)
	if err != nil {
		return errors.New("request failed or timed out; verify TLS and connectivity, then retry identical inputs")
	}
	defer res.Body.Close()
	if res.StatusCode != want {
		return statusError(res)
	}
	typ, _, _ := mime.ParseMediaType(res.Header.Get("Content-Type"))
	budget := int64(32 << 20)
	if upload != nil {
		budget = 16 << 10
	}
	raw, err := io.ReadAll(io.LimitReader(res.Body, budget+1))
	if err != nil || int64(len(raw)) > budget || typ != "application/json" || json.Unmarshal(raw, out) != nil {
		return errors.New("invalid or oversized API response")
	}
	return nil
}

package cli

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"mime/multipart"
	"os"
	"path/filepath"
	"strings"
	"unicode"
	"unicode/utf8"
)

type payload struct {
	kind, operation, digest, contentType string
	body                                 []byte
}

type receipt struct {
	Workspace   string `json:"workspaceId"`
	Product     string `json:"productId"`
	Asset       string `json:"assetId"`
	Revision    int    `json:"revision"`
	Environment string `json:"environment"`
	Kind        string `json:"kind"`
	Digest      string `json:"sourceSha256"`
	Operation   string `json:"operationId"`
}

func validText(s string, max int) bool {
	return utf8.ValidString(s) && strings.TrimSpace(s) != "" && strings.TrimSpace(s) == s &&
		strings.IndexFunc(s, unicode.IsControl) < 0 && utf8.RuneCountInString(s) <= max
}

func loadFile(path string, limit int64) ([]byte, error) {
	invalid := errors.New("file must be a readable, nonempty regular file within the upload limit")
	before, err := os.Lstat(path)
	if err != nil || !before.Mode().IsRegular() || before.Size() < 1 || before.Size() > limit {
		return nil, invalid
	}
	file, err := os.Open(path)
	if err != nil {
		return nil, invalid
	}
	defer file.Close()
	info, err := file.Stat()
	if err != nil || !os.SameFile(before, info) {
		return nil, invalid
	}
	raw, err := io.ReadAll(io.LimitReader(file, limit+1))
	if err != nil || int64(len(raw)) != info.Size() || len(raw) == 0 || int64(len(raw)) > limit {
		return nil, invalid
	}
	if bytes.Contains(raw, []byte("PRIVATE KEY-----")) {
		return nil, errors.New("private key material is not accepted")
	}
	return raw, nil
}

// The UUID is stable across CI retries. The multipart boundary and secret never enter the identity.
func operationID(fields ...string) string {
	data, _ := json.Marshal(fields)
	sum := sha256.Sum256(data)
	sum[6] = (sum[6] & 15) | 128
	sum[8] = (sum[8] & 63) | 128
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

func (o options) prepare(kind, path string) (payload, error) {
	var p payload
	name := filepath.Base(path)
	if !validText(name, 120) || strings.ContainsAny(name, "\\\"") {
		return p, errors.New("invalid filename")
	}
	var limit int64 = 64 << 20
	if kind == "firmware" {
		limit = 20 << 20
		switch strings.ToLower(filepath.Ext(name)) {
		case ".bin", ".hex", ".zip", ".gz":
		default:
			return p, errors.New("expected a .bin, .hex, .zip or .gz firmware file")
		}
	}
	raw, err := loadFile(path, limit)
	if err != nil {
		return p, err
	}
	p.kind = kind
	p.digest = fmt.Sprintf("sha256:%x", sha256.Sum256(raw))
	ids := []string{"eh-ci-v1", o.workspace, o.product, kind, name, p.digest, o.version}
	if kind == "firmware" {
		var buf bytes.Buffer
		form := multipart.NewWriter(&buf)
		form.WriteField("firmwareVersion", o.version)
		form.WriteField("hardwareTarget", o.target)
		if o.build != "" {
			form.WriteField("buildId", o.build)
		}
		part, err := form.CreateFormFile("file", name)
		if err != nil {
			return p, errors.New("could not encode firmware")
		}
		if _, err = part.Write(raw); err != nil || form.Close() != nil {
			return p, errors.New("could not encode firmware")
		}
		p.contentType = form.FormDataContentType()
		p.body = buf.Bytes()
		p.operation = operationID(append(ids, o.target, o.build)...)
	} else {
		if !utf8.Valid(raw) || len(bytes.TrimSpace(raw)) == 0 || bytes.IndexByte(raw, 0) >= 0 {
			return p, errors.New("expected a UTF-8 SBOM")
		}
		p.contentType = "application/json"
		p.body, err = json.Marshal(map[string]string{"content": string(raw), "filename": name,
			"version": o.version, "firmware": o.name, "firmwareType": o.imageType, "category": "FIRMWARE"})
		if err != nil {
			return p, errors.New("could not encode SBOM")
		}
		p.operation = operationID(append(ids, o.name, o.imageType)...)
	}
	return p, nil
}

func (c *client) upload(product string, p *payload) (receipt, error) {
	var r receipt
	if err := c.request("/products/"+product+"/ci/"+p.kind, p, &r); err != nil {
		return receipt{}, err
	}
	if r.Workspace != c.workspace || r.Product != product || !uuid.MatchString(r.Asset) ||
		r.Kind != p.kind || r.Digest != p.digest || r.Operation != p.operation || r.Environment != "TEST" || r.Revision < 1 {
		return receipt{}, errors.New("upload receipt mismatch; verify the draft before retrying")
	}
	return r, nil
}

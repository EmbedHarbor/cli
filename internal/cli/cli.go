// Package cli implements the EmbedHarbor workspace client. It never reads browser credentials.
package cli

import (
	"bytes"
	"encoding/json"
	"errors"
	"flag"
	"fmt"
	"io"
	"net/http"
	"path/filepath"
	"strings"
	"unicode"
)

const version = "0.1.0"
const help = `EmbedHarbor CLI 0.1.0 | SaaS workspace integration

  embedharbor auth status
  embedharbor products list
  embedharbor products get --product UUID
  embedharbor firmware upload --file app.bin --version 1.2 --target rev-a [--build-id ID]
  embedharbor sbom upload --file bom.json --version 1.2 --name app.bin [--type application|bootloader]
  embedharbor ci upload --firmware app.bin --sbom bom.json --version 1.2 --target rev-a
                       [--build-id ID] [--name app.bin] [--type application|bootloader]
  embedharbor version

Add --json for machine-readable output. Put options after the command.
Set EMBEDHARBOR_API_KEY or EMBEDHARBOR_API_KEY_FILE from Settings > Access.
Use --workspace UUID / EMBEDHARBOR_WORKSPACE_ID and --product UUID / EMBEDHARBOR_PRODUCT_ID.
Uploads require both IDs and write TEST draft assets only. CI uploads firmware first,
then the SBOM. A nonzero exit can mean partial success. Retry identical inputs.
Default origin https://app.embedharbor.com. Use EMBEDHARBOR_URL for a trusted HTTPS origin.
`

type options struct {
	command, workspace, product, firmware, sbom, version, target, build, name, imageType string
	json                                                                                 bool
}

func parse(args []string, get env) (options, error) {
	o := options{}
	invalid := errors.New("invalid command or options; run embedharbor --help")
	if len(args) < 2 {
		return o, invalid
	}
	o.command = strings.Join(args[:2], " ")
	fs := flag.NewFlagSet("embedharbor", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	fs.BoolVar(&o.json, "json", false, "")
	fs.StringVar(&o.workspace, "workspace", get("EMBEDHARBOR_WORKSPACE_ID"), "")
	write := false
	switch o.command {
	case "auth status", "products list":
	case "products get":
	case "ci upload", "firmware upload", "sbom upload":
		write = true
		fs.StringVar(&o.version, "version", "", "")
		if o.command != "sbom upload" {
			arg := "file"
			if o.command == "ci upload" {
				arg = "firmware"
			}
			fs.StringVar(&o.firmware, arg, "", "")
			fs.StringVar(&o.target, "target", "", "")
			fs.StringVar(&o.build, "build-id", "", "")
		}
		if o.command != "firmware upload" {
			arg := "file"
			if o.command == "ci upload" {
				arg = "sbom"
			}
			fs.StringVar(&o.sbom, arg, "", "")
			fs.StringVar(&o.name, "name", "", "")
			fs.StringVar(&o.imageType, "type", "application", "")
		}
	default:
		return o, invalid
	}
	productRequired := write || o.command == "products get"
	if productRequired {
		fs.StringVar(&o.product, "product", get("EMBEDHARBOR_PRODUCT_ID"), "")
	}
	if err := fs.Parse(args[2:]); errors.Is(err, flag.ErrHelp) {
		return o, err
	} else if err != nil || fs.NArg() != 0 {
		return o, invalid
	}
	o.workspace = strings.ToLower(o.workspace)
	o.product = strings.ToLower(o.product)
	if (write || o.workspace != "") && !uuid.MatchString(o.workspace) {
		return o, errors.New("specify --workspace UUID or EMBEDHARBOR_WORKSPACE_ID (see auth status)")
	}
	if productRequired && !uuid.MatchString(o.product) {
		return o, errors.New("specify --product UUID or EMBEDHARBOR_PRODUCT_ID")
	}
	if !write {
		return o, nil
	}
	if !validText(o.version, 64) {
		return o, errors.New("provide --version (1-64 characters)")
	}
	if o.command != "sbom upload" && (o.firmware == "" || !validText(o.target, 160) || (o.build != "" && !validText(o.build, 64))) {
		return o, errors.New("provide firmware file and --target (1-160 characters); --build-id is optional (1-64 characters)")
	}
	if o.command == "ci upload" && o.name == "" {
		o.name = filepath.Base(o.firmware)
	}
	if o.command != "firmware upload" && (o.sbom == "" || !validText(o.name, 160) || (o.imageType != "application" && o.imageType != "bootloader")) {
		return o, errors.New("provide SBOM file, firmware --name and a valid --type")
	}
	return o, nil
}

type contextInfo struct {
	Tenant    string `json:"tenantId"`
	Workspace string `json:"workspaceId"`
}
type product struct {
	ID      string `json:"id"`
	Profile struct {
		Name    string `json:"name"`
		Version string `json:"version"`
	} `json:"profile"`
}
type uploadResult struct {
	Completed []receipt `json:"completed"`
	Failed    string    `json:"failed,omitempty"`
}

func (o options) execute(c *client) (any, error) {
	switch o.command {
	case "auth status":
		var info contextInfo
		if err := c.request("/cli/context", nil, &info); err != nil {
			return nil, err
		}
		if !uuid.MatchString(info.Tenant) || !uuid.MatchString(info.Workspace) || (o.workspace != "" && info.Workspace != o.workspace) {
			return nil, errors.New("invalid workspace context")
		}
		return info, nil
	case "products list", "products get":
		var rows []product
		if o.product != "" {
			var p product
			if err := c.request("/products/"+o.product, nil, &p); err != nil {
				return nil, err
			}
			if p.ID != o.product {
				return nil, errors.New("unexpected product ID")
			}
			rows = []product{p}
		} else if err := c.request("/products", nil, &rows); err != nil {
			return nil, err
		}
		if rows == nil {
			return nil, errors.New("invalid product response")
		}
		for i := range rows {
			if !uuid.MatchString(rows[i].ID) {
				return nil, errors.New("invalid product ID")
			}
			clean := func(s string) string {
				return strings.Map(func(r rune) rune {
					if unicode.IsControl(r) || unicode.In(r, unicode.Cf) {
						return ' '
					}
					return r
				}, strings.ReplaceAll(s, c.key, "[redacted]"))
			}
			rows[i].Profile.Name = clean(rows[i].Profile.Name)
			rows[i].Profile.Version = clean(rows[i].Profile.Version)
		}
		if o.product != "" {
			return rows[0], nil
		}
		return rows, nil
	}
	// Check both local inputs before the first write.
	var pending []payload
	for _, part := range []struct{ kind, path string }{{"firmware", o.firmware}, {"sbom", o.sbom}} {
		if part.path == "" {
			continue
		}
		data, err := o.prepare(part.kind, part.path)
		if err != nil {
			return nil, fmt.Errorf("%s input: %w", part.kind, err)
		}
		if bytes.Contains(data.body, []byte(c.key)) {
			return nil, errors.New("input contains the API key")
		}
		pending = append(pending, data)
	}
	result := uploadResult{Completed: []receipt{}}
	for i := range pending {
		p := &pending[i]
		r, err := c.upload(o.product, p)
		if err != nil {
			result.Failed = p.kind
			return result, fmt.Errorf("%s upload not confirmed: %w", p.kind, err)
		}
		result.Completed = append(result.Completed, r)
	}
	return result, nil
}

func render(out io.Writer, v any) {
	switch x := v.(type) {
	case contextInfo:
		fmt.Fprintf(out, "Authenticated\nOrganization  %s\nWorkspace     %s\n", x.Tenant, x.Workspace)
	case product:
		fmt.Fprintf(out, "%s  %s  %s\n", x.ID, x.Profile.Name, x.Profile.Version)
	case []product:
		if len(x) == 0 {
			fmt.Fprintln(out, "No active products.")
		}
		for _, p := range x {
			render(out, p)
		}
	case uploadResult:
		for _, r := range x.Completed {
			fmt.Fprintf(out, "TEST  %s  %s  revision %d  %s\n", r.Kind, r.Asset, r.Revision, r.Digest)
		}
	}
}

// Run returns 0 for success, 2 for command/configuration errors and 1 for unconfirmed operations.
func Run(args []string, get func(string) string, out, stderr io.Writer) int {
	return run(args, get, out, stderr, nil)
}

func run(args []string, get env, out, stderr io.Writer, transport http.RoundTripper) int {
	if len(args) == 0 || (len(args) == 1 && (args[0] == "help" || args[0] == "--help" || args[0] == "-h")) {
		fmt.Fprint(out, help)
		return 0
	}
	if len(args) == 1 && (args[0] == "version" || args[0] == "--version") {
		fmt.Fprintln(out, version)
		return 0
	}
	o, err := parse(args, get)
	if errors.Is(err, flag.ErrHelp) {
		fmt.Fprint(out, help)
		return 0
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	c, err := newClient(get, o.workspace, transport)
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 2
	}
	result, err := o.execute(c)
	if result != nil {
		if o.json {
			if e := json.NewEncoder(out).Encode(result); e != nil {
				fmt.Fprintln(stderr, "cannot write output")
				return 1
			}
		} else {
			render(out, result)
		}
	}
	if err != nil {
		fmt.Fprintln(stderr, err)
		return 1
	}
	return 0
}

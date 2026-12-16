package topology

import (
	"bytes"
	"crypto/sha256"
	_ "embed"
	"errors"
	"fmt"
	"maps"
	"os"
	"path/filepath"
	"text/template"
)

//go:embed templates/profile.tmpl
var defaultTemplate string

var ErrRenderInput = errors.New("invalid export directory, profile or template")

type Options struct {
	Out, Client, Template string
	Warn                  func(string, string)
}
type Artifact struct {
	Path  string `json:"path"`
	Count int    `json:"count"`
	SHA   string `json:"sha256"`
}
type Renderer interface {
	Render(TopologyIR, Options, *template.Template, string) (Artifact, error)
}
type profile string

var Registry = map[string]Renderer{"surge": profile("surge"), "egern": profile("egern"), "mihomo": profile("mihomo"), "singbox": profile("singbox")}

func (p profile) Render(t TopologyIR, o Options, tmpl *template.Template, tmp string) (Artifact, error) {
	groups := map[string][]row{}
	format := string(p)
	for _, n := range t.Nodes {
		for _, v := range n.Inbounds[format] {
			copy := maps.Clone(v.ResolvedCreds)
			if format == "egern" {
				for k, opt := range copy {
					copy[k] = maps.Clone(opt.(row))
				}
			}
			groups[n.Name] = append(groups[n.Name], copy)
		}
	}
	var a Artifact
	err := t.Nodes.render(format, groups, o.Warn, func(name string, b []byte, e error) error {
		if e != nil {
			return ErrRenderInput
		}
		var buf bytes.Buffer
		if tmpl.Execute(&buf, struct {
			Client, Body string
			Count        int
		}{format, string(b), a.Count}) != nil || !bytes.Contains(buf.Bytes(), b) {
			return ErrRenderInput
		}
		a.Path = filepath.Join(o.Out, name)
		a.SHA = fmt.Sprintf("%x", sha256.Sum256(buf.Bytes()))
		return os.WriteFile(filepath.Join(tmp, name), buf.Bytes(), 0600)
	}, &a.Count)
	return a, err
}
func RenderOffline(t TopologyIR, o Options) ([]Artifact, error) {
	if t.ValidateRelayInvariants() != nil || len(t.Nodes) == 0 || o.Out == "" {
		return nil, ErrRenderInput
	}
	if _, e := os.Lstat(o.Out); !os.IsNotExist(e) {
		return nil, ErrRenderInput
	}
	if o.Warn == nil {
		o.Warn = func(string, string) {}
	}
	formats := []string{"surge", "egern", "mihomo", "singbox"}
	if o.Client != "" {
		if Registry[o.Client] == nil {
			return nil, ErrRenderInput
		}
		formats = []string{o.Client}
	}
	raw := defaultTemplate
	if o.Template != "" {
		b, e := os.ReadFile(o.Template)
		if e != nil || len(b) > 1<<20 {
			return nil, ErrRenderInput
		}
		raw = string(b)
	}
	tmpl, e := template.New("profile").Option("missingkey=error").Parse(raw)
	if e != nil {
		return nil, ErrRenderInput
	}
	tmp, e := os.MkdirTemp(filepath.Dir(o.Out), ".adam-render-*")
	if e != nil {
		return nil, e
	}
	defer os.RemoveAll(tmp)
	var result []Artifact
	for _, k := range formats {
		a, e := Registry[k].Render(t, o, tmpl, tmp)
		if e != nil {
			return nil, e
		}
		result = append(result, a)
	}
	if e = os.Rename(tmp, o.Out); e != nil {
		return nil, e
	}
	return result, nil
}

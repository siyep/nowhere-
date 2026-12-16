package main

import (
	"context"
	"errors"
	"flag"
	"github.com/siyep/nowhere-/core/internal/clientexport"
	"github.com/siyep/nowhere-/core/internal/fleet"
	"github.com/siyep/nowhere-/core/internal/topology"
	"io"
	"os"
	"path/filepath"
	"strings"
	"time"
)

func renderCommand(args []string, out io.Writer) int {
	fs := flag.NewFlagSet("render", flag.ContinueOnError)
	fs.SetOutput(io.Discard)
	var o topology.Options
	fs.StringVar(&o.Out, "out", "", "")
	fs.StringVar(&o.Template, "template", "", "")
	fs.StringVar(&o.Client, "client", "", "")
	all := fs.Bool("all", false, "")
	fs.Bool("json", false, "")
	fragments := fs.String("fragments", "", "")
	inv := fs.String("inventory", inventoryPath(), "")
	relay := fs.String("override-addr", "", "")
	if fs.Parse(args) != nil || fs.NArg() != 0 || o.Out == "" || *all == (o.Client != "") {
		return 2
	}
	if o.Client == "sing-box" {
		o.Client = "singbox"
	}
	if o.Client != "" && topology.Registry[o.Client] == nil {
		return 2
	}
	root := os.Getenv("ADAM_ROOT_PREFIX")
	if root == "" {
		root = "/"
	} // Suppress legacy online public-IP discovery.
	t := topology.TopologyIR{Nodes: topology.Nodes{{Name: "local"}}}
	if *fragments != "" {
		ns, e := fleet.Load(*inv)
		if e != nil || len(ns) == 0 || *relay != "" {
			return 2
		}
		t = ns.Topology()
	}
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	for i, n := range t.Nodes {
		for _, format := range []string{"surge", "mihomo", "singbox"} {
			if !*all && o.Client != format && !(o.Client == "egern" && format == "surge") {
				continue
			}
			var b []byte
			if *fragments != "" {
				p := filepath.Join(*fragments, n.Name, format+".raw")
				info, e := os.Lstat(p)
				if e != nil || info.Mode() != 0600 || info.Size() > 16<<20 {
					return 2
				}
				b, e = os.ReadFile(p)
				if e != nil {
					return 1
				}
			} else {
				s, e := clientexport.RenderVia(ctx, format, root, strings.TrimSuffix(CoreVersion, "-core"), *relay, nil)
				if e != nil {
					return 2
				}
				raw, e := clientexport.Raw(format, s)
				if e != nil {
					return 2
				}
				b = []byte(raw)
			}
			if t.Nodes[i].Add(format, b) != nil {
				return 2
			}
		}
	}
	files, e := topology.RenderOffline(t, o)
	if errors.Is(e, topology.ErrRenderInput) {
		return 2
	}
	if e != nil {
		return 1
	}
	return output(out, files, 0)
}

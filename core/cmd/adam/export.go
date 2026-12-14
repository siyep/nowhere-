package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"io"
	"os"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/clientexport"
	"github.com/siyep/nowhere-/core/internal/i18n"
)

func handleClientExport(args []string, stdout, stderr io.Writer, opts cliOpts, loc i18n.Localizer) int {
	var format string
	fs := flag.NewFlagSet("export", flag.ContinueOnError)
	fs.SetOutput(stderr)
	fs.StringVar(&format, "format", "", "mihomo, singbox, surge")
	override := fs.String("override-addr", "", "relay host:port")
	raw := fs.Bool("raw", false, "print only client entries")
	if len(args) > 0 && !strings.HasPrefix(args[0], "-") {
		format, args = args[0], args[1:]
	}
	if fs.Parse(args) != nil || fs.NArg() != 0 {
		return 1
	}
	args = nil
	if format != "" {
		args = []string{format}
	} else if *raw {
		return 1
	}
	ui := opts.prompter(stderr)
	interactive := ui.IsTerminal() && !opts.NonInteractive
	switch len(args) {
	case 1:
		format = args[0]
	case 0:
		if opts.NonInteractive {
			fmt.Fprintln(stderr, "usage: adam export <mihomo|singbox|surge>")
			return 1
		}
		if interactive {
			fmt.Fprintln(stderr, loc.T("导出多客户端配置片段"))
		}
		fmt.Fprintln(stderr, "1) Mihomo / Clash Meta\n2) sing-box\n3) Surge\n0)", loc.T("取消"))
		answer, err := ui.Line(loc.T("选择导出格式") + " [0-3]: ")
		if err != nil && err != io.EOF {
			fmt.Fprintln(stderr, err)
			return 1
		}
		switch strings.TrimSpace(answer) {
		case "1":
			format = "mihomo"
		case "2":
			format = "singbox"
		case "3":
			format = "surge"
		case "", "0":
			return 0
		default:
			fmt.Fprintln(stderr, loc.T("无效选择"))
			return 1
		}
	default:
		fmt.Fprintln(stderr, "usage: adam export <mihomo|singbox|surge>")
		return 1
	}
	root := os.Getenv("ADAM_ROOT_PREFIX")
	ctx, cancel := context.WithTimeout(context.Background(), 30*time.Second)
	defer cancel()
	version := strings.TrimSuffix(CoreVersion, "-core")
	data, err := clientexport.RenderVia(ctx, format, root, version, *override, func(name string) {
		fmt.Fprintf(stderr, "%s %q (%s)\n", loc.T("已跳过不兼容的 XHTTP 分离节点，请使用 Xray 分享链接。当前导出格式不支持该组合或附加加密。"), name, format)
	})
	if err == nil && *raw {
		data, err = clientexport.Raw(format, data)
	}
	if err == nil {
		_, err = io.WriteString(stdout, data)
	}
	if err != nil {
		if interactive && errors.Is(err, clientexport.ErrFormat) {
			fmt.Fprintln(stderr, loc.T("不支持的导出格式（可用: mihomo / singbox / surge）:"), format)
		} else {
			fmt.Fprintln(stderr, err)
		}
		return 1
	}
	return 0
}

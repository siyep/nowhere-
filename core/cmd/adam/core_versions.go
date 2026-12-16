package main

import (
	"context"
	"errors"
	"flag"
	"fmt"
	"github.com/siyep/nowhere-/core/internal/corepin"
	"github.com/siyep/nowhere-/core/internal/execx"
	"github.com/siyep/nowhere-/core/internal/integrity"
	"github.com/siyep/nowhere-/core/internal/lock"
	"github.com/siyep/nowhere-/core/internal/netdl"
	"github.com/siyep/nowhere-/core/internal/nowhere"
	"github.com/siyep/nowhere-/core/internal/ports"
	"github.com/siyep/nowhere-/core/internal/realm"
	"github.com/siyep/nowhere-/core/internal/service"
	"github.com/siyep/nowhere-/core/internal/snell"
	"github.com/siyep/nowhere-/core/internal/xray"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
)

func coreCommand(g guide, opts cliOpts, args []string) error {
	if os.Geteuid() != 0 || os.Getenv("ADAM_ROOT_PREFIX") != "" {
		return errors.New("core management requires root")
	}
	if len(args) == 0 && g.ui.IsTerminal() && !opts.NonInteractive {
		name, e := g.choose("核心版本管理", "0", choice{"xray", "Xray"}, choice{"snell", "Snell"}, choice{"realm", "Realm"}, choice{"nowhere", "Nowhere"}, choice{"0", "返回"})
		if e != nil || name == "0" {
			return e
		}
		act, e := g.choose("选择核心操作", "list", choice{"list", "查看锁定和快照"}, choice{"set", "指定版本安装、升级或降级并锁定"}, choice{"unlock", "解除版本锁定"}, choice{"rollback", "恢复成对快照"}, choice{"0", "返回"})
		if e != nil || act == "0" {
			return e
		}
		args = []string{act, name}
		if act == "set" {
			tag, e := g.line("版本标签（例如 v3.6.1）")
			if e != nil || tag == "" {
				return e
			}
			args = append(args, "--tag", tag)
			if name == "snell" {
				sha, e := g.line("输入可信的 Snell 可执行文件 SHA-256")
				if e != nil {
					return e
				}
				args = append(args, "--sha256", sha)
			}
		}
		if act == "rollback" {
			n, e := g.choose("恢复成对快照", "0", choice{"1", "上一版"}, choice{"2", "上两版"}, choice{"0", "取消"})
			if e != nil || n == "0" {
				return e
			}
			args = append(args, "--index", n)
		}
		if act != "list" {
			ok, e := g.confirm("确认更改核心版本或锁定状态？", false)
			if e != nil || !ok {
				return e
			}
		}
	}
	if len(args) < 2 || corepin.Paths(args[1]).Root == "" {
		return errors.New("adam core set|list|rollback|unlock xray|snell|realm|nowhere [--tag VERSION] [--sha256 HEX] [--index 1|2]")
	}
	name := args[1]
	p := corepin.Paths(name)
	fs := flag.NewFlagSet("core", flag.ContinueOnError)
	since := fs.String("since", "", "prior generation")
	tag := fs.String("tag", "", "release")
	sha := fs.String("sha256", "", "Snell ELF digest")
	index := fs.Int("index", 1, "generation")
	host := fs.String("host", "", "public host")
	if e := fs.Parse(args[2:]); e != nil || fs.NArg() != 0 {
		return errors.New("invalid core arguments")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Minute)
	defer cancel()
	l, e := lock.Acquire(ctx, "/run/adam-core-change.lock")
	if e != nil {
		return e
	}
	defer l.Close()
	ctl := service.Controller{Init: service.DetectInit(os.Getenv("SVC_INIT_OVERRIDE")), Runner: execx.Runner{}}
	exe, e := os.Executable()
	if e != nil {
		return e
	}
	switch args[0] {
	case "list":
		fmt.Fprintf(g.out, "%s pin=%q snapshots=%d\n", name, p.Tag(), len(p.List()))
		return nil
	case "unlock":
		if name == "xray" {
			if err := xray.UnlockChannel(ctx); err != nil {
				return err
			}
		}
		return p.Pin("")
	case "rollback":
		if *since != "" {
			l := p.List()
			if len(l) == 0 || filepath.Base(l[0]) == *since {
				return errors.New("no new rollback generation")
			}
		}
		path := "/run/adam-maintain.lock"
		if name == "xray" {
			path = "/run/adam-xray-config.lock"
		}
		ctx, lease, e := lock.Hold(ctx, path)
		if e != nil {
			return e
		}
		defer lease.Close()
		stop := func() error {
			if ctl.Init == "none" {
				return nil
			}
			units := []string{map[string]string{"xray": "adam-xray", "realm": "adam-realm", "snell": "snell", "nowhere": "nowhere"}[name]}
			if name == "snell" {
				_, extra := ports.SnellPorts(ports.Discover(ctx, ""))
				for _, port := range extra {
					units = append(units, "snell-port@"+strconv.Itoa(port))
				}
			}
			return ports.StopManaged(ctx, ctl, name, p.Bin, units...)
		}
		return p.Restore(*index, stop, func() error {
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), 2*time.Minute)
			defer cancel()
			switch name {
			case "xray":
				return xray.Repair(ctx, ctl)
			case "snell":
				return snell.Repair(ctx, ctl)
			case "realm":
				return realm.Repair(ctx, ctl)
			default:
				return nowhere.Repair(ctx, ctl, exe)
			}
		})
	case "set":
		if _, e = netdl.ParseVersion(*tag); e != nil {
			return e
		}
		return installCore(ctx, ctl, exe, name, "v"+strings.TrimPrefix(*tag, "v"), *sha, *host)
	default:
		return errors.New("unknown core action")
	}
}
func installCore(ctx context.Context, ctl service.Controller, exe, name, tag, sha, host string) error {
	if name == "snell" && sha == "" {
		var err error
		sha, err = integrity.SnellLock()
		if err != nil {
			return err
		}
	}
	ctx = corepin.Strict(ctx, sha)
	var version string
	var e error
	switch name {
	case "xray":
		version, e = xray.Install(ctx, ctl, xray.InstallOptions{Tag: tag, Host: host, Reinstall: true})
	case "realm":
		version, e = realm.Install(ctx, ctl, tag, true, nil)
	case "snell":
		if len(sha) != 64 {
			return errors.New("Snell requires --sha256 of the trusted ELF")
		}
		version, e = snell.Install(ctx, ctl, tag, snell.Config{}, nil, snell.InstallUI{})
	case "nowhere":
		if nowhere.Role() == "" {
			return errors.New("configure a role first: adam nowhere install|install-egress --tag VERSION")
		}
		_, version, e = nowhere.Update(ctx, ctl, nowhere.InstallOptions{Adam: exe, Tag: tag, SyncPorts: true}, nil)
	default:
		return errors.New("unsupported core")
	}
	if e != nil {
		return e
	}
	if version == "" {
		return errors.New("core version not activated")
	}
	return corepin.Paths(name).Pin(version)
}

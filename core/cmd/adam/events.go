package main

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"github.com/siyep/nowhere-/core/internal/config"
	"github.com/siyep/nowhere-/core/internal/notify"
	"io"
	"os"
	"path/filepath"
	"slices"
)

func eventCommand(args []string, out io.Writer) int {
	if len(args) < 1 || len(args) > 2 || len(args) == 2 && args[1] != "--json" || !slices.Contains([]string{"test", "status"}, args[0]) {
		return 2
	}
	root := os.Getenv("ADAM_ROOT_PREFIX")
	c, e := notify.Load(filepath.Join(root, notify.ConfigPath))
	if e != nil && !os.IsNotExist(e) {
		return 2
	}
	if args[0] == "test" {
		if root != "" || e != nil {
			return 2
		}
		if notify.Dispatch(context.Background(), c, notify.StatePath, notify.HTTP{}, notify.Event{Type: "test", Fingerprint: "test", Severity: notify.Info}) != nil {
			return 1
		}
	}
	if json.NewEncoder(out).Encode(map[string]any{"configured": e == nil, "channels": len(c.Channels), "cooldown_hours": c.Hours, "action": args[0]}) != nil {
		return 1
	}
	return 0
}
func (m maintenanceUI) events() error {
	g := guide{m.out, m.ui, m.loc}
	g.print("仅主动推送，不监听端口。请从本机 0600 文件导入配置。")
	act, e := g.choose("告警推送设置", "0", choice{"status", "查看推送状态"}, choice{"import", "导入告警配置"}, choice{"test", "发送测试通知"}, choice{"0", "返回"})
	if e != nil || act == "0" {
		return e
	}
	if act == "import" {
		p, e := g.line("本机告警 JSON 文件路径")
		if e != nil {
			return e
		}
		c, e := notify.Load(p)
		if e != nil {
			return errors.New(m.loc.T("请检查配置文件内容和 0600 权限"))
		}
		ok, e := g.confirm("覆盖本机告警推送配置？", false)
		if e != nil || !ok {
			return e
		}
		b, _ := json.Marshal(c)
		if e = os.MkdirAll("/etc/adam", 0700); e != nil {
			return e
		}
		if e = config.WriteAtomic(notify.ConfigPath, b, 0600); e != nil {
			return e
		}
		act = "status"
	}
	if eventCommand([]string{act}, m.out) != 0 {
		return fmt.Errorf("%s", m.loc.T("请检查配置文件内容和 0600 权限"))
	}
	return nil
}

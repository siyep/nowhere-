package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/siyep/nowhere-/core/internal/tuning"
	"golang.org/x/sys/unix"
	"io"
	"os"
	"strconv"
	"time"
)

func (t tuningCLI) ssh(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tune ssh", flag.ContinueOnError)
	fs.SetOutput(t.err)
	disable := fs.Bool("disable-password", false, "disable password login after verification")
	weak := fs.Bool("allow-weak-key", false, "allow RSA 2048-3071")
	closeOld := fs.Bool("close-old-firewall-ports", false, "remove explicit old SSH port rules after confirmation")
	status := fs.Bool("status", false, "display effective SSH settings")
	stage := fs.String("stage", "", "prepare | commit")
	dir := fs.String("backup-dir", "", "SSH backup")
	rollback := fs.Bool("rollback", false, "restore backup")
	port := fs.Int("port", 0, "SSH port")
	file := fs.String("key-file", "", "OpenSSH public key file or -")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("usage: adam --yes tune ssh --port PORT --key-file FILE")
	}
	g := guide{t.out, t.ui, t.loc}
	if *status || len(args) == 0 {
		fmt.Fprint(t.out, t.manager.SSHStatus(ctx, t.loc.T))
		if *status || !t.interactive() {
			return nil
		}
		action, e := g.choose("SSH 管理", "0", choice{"port", "只更改端口"}, choice{"disable", "只禁密码（复用现有公钥）"}, choice{"both", "更改端口并禁密码"}, choice{"keys", "导入或查看公钥"}, choice{"recover", "回滚 SSH 配置"}, choice{"0", "返回"})
		if e != nil || action == "0" {
			return e
		}
		if action == "recover" {
			*dir, e = g.line("SSH 备份目录")
			if e != nil || *dir == "" {
				return e
			}
			ok, e := g.confirm("恢复备份并重新加载 SSH？", false)
			if e != nil || !ok {
				return e
			}
			*rollback = true
		}
		if action == "port" || action == "both" {
			v, e := g.field("新的 SSH 端口（22 或 1024–65535）", "", func(v string) bool { p, _ := strconv.Atoi(v); return tuning.SSHPort(p) }, "端口无效")
			if e != nil {
				return e
			}
			*port, _ = strconv.Atoi(v)
		}
		*disable = action == "both" || action == "disable"
		if action == "keys" || action == "both" {
			*file = "paste"
		}
	}
	if *rollback {
		*stage = "rollback"
	}
	if *stage == "commit" || *stage == "rollback" || *stage == "watchdog" {
		if *dir == "" || *file != "" || *port != 0 || *disable || *closeOld || *weak {
			return fmt.Errorf("use --backup-dir DIR")
		}
		return t.manager.FinishSSH(ctx, *dir, *stage)
	}
	if *stage != "" && *stage != "prepare" {
		return fmt.Errorf("unknown SSH stage")
	}
	if *dir != "" || *port != 0 && !tuning.SSHPort(*port) || *port == 0 && (*closeOld || !*disable && *file == "") {
		return fmt.Errorf("use --port 22|1024..65535, --key-file or --disable-password")
	}
	g.print("警告：SSH 配置错误可能锁死服务器。请先开放云安全组，保留当前会话和控制台。")
	if tuning.AlpineLocked() {
		g.print("警告：Alpine 的 root 账户已锁定，公钥登录可能失败。")
	}
	var key tuning.SSHKey
	if *file != "" {
		var line string
		if *file == "paste" && t.interactive() {
			v, e := g.line("粘贴一行 OpenSSH 公钥（不要粘贴私钥）：")
			if e != nil || v == "" {
				return e
			}
			line = v
		} else {
			f := os.Stdin
			if *file != "-" {
				var err error
				f, err = os.Open(*file)
				if err != nil {
					return err
				}
				defer f.Close()
			}
			b, e := io.ReadAll(io.LimitReader(f, 16385))
			if e != nil || len(b) > 16384 {
				return fmt.Errorf("invalid public key file")
			}
			line = string(b)
		}
		var err error
		key, err = tuning.ParseSSHKey(ctx, line)
		if err != nil {
			return err
		}
	} else if *disable {
		keys := tuning.AuthorizedKeys(ctx)
		if len(keys) == 0 {
			return fmt.Errorf("%s", t.loc.T("请先导入可用的 root 公钥"))
		}
		key = keys[0]
		for _, k := range keys {
			if !k.Weak {
				key = k
				break
			}
		}
	}
	if key.Line != "" {
		fmt.Fprintln(t.out, t.loc.T("公钥指纹"), key.Fingerprint)
	}
	if key.Weak && !*weak {
		g.print("警告：RSA 少于 3072 位，建议改用 Ed25519。")
		if !t.interactive() {
			return fmt.Errorf("RSA 2048–3071 requires --allow-weak-key")
		}
		ok, e := g.confirm("仍使用较弱的 RSA 密钥？", false)
		if e != nil || !ok {
			return e
		}
	}
	if t.interactive() && !t.opts.AssumeYes {
		ok, err := g.confirm("确认执行所选 SSH 操作？", false)
		if err != nil || !ok {
			return err
		}
	} else if !t.opts.AssumeYes {
		return fmt.Errorf("explicit --yes required")
	}
	backup, deadline, e := t.manager.PrepareSSH(ctx, tuning.SSHOptions{Port: *port, Key: key, DisablePassword: *disable, CloseOld: *closeOld})
	if backup != "" {
		fmt.Fprintln(t.out, t.loc.T("SSH 备份目录"), backup)
	}
	if e != nil {
		return e
	}
	if deadline.IsZero() {
		g.print("公钥已导入")
		return nil
	}
	g.print("保留当前连接，在新终端验证密钥登录。确认前不要关闭旧会话，超时会自动回滚。")
	if *port == 0 {
		*port = t.manager.LoginPort(backup)
	}
	fmt.Fprintf(t.out, "ssh -o PreferredAuthentications=publickey -p %d root@SERVER_IP\n", *port)
	if *stage == "prepare" || !t.interactive() {
		fmt.Fprintf(t.out, "%s %s\nadam tune ssh --stage commit --backup-dir %s\n", t.loc.T("确认期限"), deadline.Format(time.RFC3339), backup)
		return nil
	}
	if !t.confirmSSH(deadline) {
		return t.manager.FinishSSH(ctx, backup, "rollback")
	}
	return t.manager.FinishSSH(ctx, backup, "commit")
}
func (t tuningCLI) confirmSSH(deadline time.Time) bool {
	fmt.Fprintln(t.out, t.loc.T("仅在新终端登录成功后输入 CONFIRM，其他输入回滚："))
	defer fmt.Fprintln(t.out)
	fd := []unix.PollFd{{Fd: int32(os.Stdin.Fd()), Events: unix.POLLIN}}
	for time.Now().Before(deadline) {
		fmt.Fprintf(t.out, "\r%s %3ds ", t.loc.T("自动回滚倒计时"), int(time.Until(deadline).Seconds()))
		n, e := unix.Poll(fd, 1000)
		if e == unix.EINTR {
			continue
		}
		if e != nil {
			return false
		}
		if n > 0 {
			v, e := t.ui.Line("")
			return e == nil && v == "CONFIRM" && time.Now().Before(deadline)
		}
	}
	return false
}

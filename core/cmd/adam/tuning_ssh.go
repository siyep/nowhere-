package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/siyep/nowhere-/core/internal/tuning"
	"io"
	"os"
	"strconv"
	"time"
)

func (t tuningCLI) ssh(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tune ssh", flag.ContinueOnError)
	fs.SetOutput(t.err)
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
	if *rollback {
		*stage = "rollback"
	}
	if *stage == "commit" || *stage == "rollback" || *stage == "watchdog" {
		if *dir == "" || *file != "" || *port != 0 {
			return fmt.Errorf("use --backup-dir DIR")
		}
		return t.manager.FinishSSH(ctx, *dir, *stage)
	}
	if *stage != "" && *stage != "prepare" {
		return fmt.Errorf("unknown SSH stage")
	}
	g := guide{t.out, t.ui, t.loc}
	g.print("警告：仅为 root 导入公钥并禁用密码。请先开放云安全组新端口，保留当前会话与控制台，另开窗口验证密钥登录。")
	if *port == 0 && t.interactive() {
		p, e := g.port("新的 SSH 端口（1–65535）", "")
		if e != nil {
			return e
		}
		*port, _ = strconv.Atoi(p)
	}
	if *port < 1 || *port > 65535 {
		return fmt.Errorf("supply --port 1..65535")
	}
	var line string
	if *file == "" && t.interactive() {
		var err error
		line, err = g.line("粘贴一行 OpenSSH 公钥（不要粘贴私钥）：")
		if err != nil {
			return err
		}
	} else {
		if *file == "" {
			return fmt.Errorf("supply --key-file PATH or -")
		}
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
	key, e := tuning.ParseSSHKey(ctx, line)
	if e != nil {
		return e
	}
	fmt.Fprintln(t.out, t.loc.T("公钥指纹"), key.Fingerprint)
	if key.Weak {
		g.print("警告：RSA 少于 3072 位，建议改用 Ed25519。")
	}
	if t.interactive() && !t.opts.AssumeYes {
		ok, err := g.confirm("更改 SSH 端口并仅允许密钥登录？", false)
		if err != nil || !ok {
			return err
		}
	} else if !t.opts.AssumeYes {
		return fmt.Errorf("explicit --yes required")
	}
	backup, deadline, e := t.manager.PrepareSSH(ctx, tuning.SSHOptions{Port: *port, Key: key, DisablePassword: true})
	if backup != "" {
		fmt.Fprintln(t.out, t.loc.T("SSH 备份目录"), backup)
	}
	if e != nil {
		return e
	}
	g.print("保留当前连接，在新终端验证密钥登录。确认前不要关闭旧会话，超时会自动回滚。")
	fmt.Fprintf(t.out, "ssh -o PasswordAuthentication=no -p %d root@SERVER_IP\n", *port)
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
	answer := make(chan bool, 1)
	go func() { v, e := t.ui.Line(""); answer <- e == nil && v == "CONFIRM" }()
	tick := time.NewTicker(time.Second)
	defer tick.Stop()
	defer fmt.Fprintln(t.out)
	for time.Now().Before(deadline) {
		fmt.Fprintf(t.out, "\r%s %3ds ", t.loc.T("自动回滚倒计时"), int(time.Until(deadline).Seconds()))
		select {
		case ok := <-answer:
			return ok
		case <-tick.C:
		}
	}
	return false
}

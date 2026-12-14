package main

import (
	"context"
	"flag"
	"fmt"
	"github.com/siyep/nowhere-/core/internal/tuning"
	"io"
	"os"
	"strconv"
	"strings"
)

func (t tuningCLI) ssh(ctx context.Context, args []string) error {
	fs := flag.NewFlagSet("tune ssh", flag.ContinueOnError)
	fs.SetOutput(t.err)
	port := fs.Int("port", 0, "SSH port")
	file := fs.String("key-file", "", "OpenSSH public key file or -")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 {
		return fmt.Errorf("usage: adam --yes tune ssh --port PORT --key-file FILE")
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
	backup, e := t.manager.SSH(ctx, *port, key)
	if backup != "" {
		fmt.Fprintln(t.out, t.loc.T("SSH 备份目录"), backup)
	}
	if e != nil {
		return e
	}
	host := "SERVER_IP"
	if fields := strings.Fields(os.Getenv("SSH_CONNECTION")); len(fields) == 4 {
		host = fields[2]
	}
	fmt.Fprintf(t.out, "ssh -p %d root@%s\n", *port, host)
	return nil
}

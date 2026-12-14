package main

import (
	"flag"
	"github.com/siyep/nowhere-/core/internal/xray"
	"strings"
)

func credentialFlags(fs *flag.FlagSet) func() (*xray.Credentials, error) {
	source := fs.String("credentials", "", "JSON file, - for stdin, env:VAR, node:TAG or backup:FILE")
	tag := fs.String("source-tag", "", "inbound tag in source")
	uuid := fs.String("uuid", "", "single VLESS UUID")
	ids := fs.String("short-ids", "", "comma-separated short IDs")
	names := fs.String("server-names", "", "comma-separated REALITY names")
	dest := fs.String("dest", "", "REALITY host:port")
	return func() (*xray.Credentials, error) {
		if *source == "" && *uuid == "" && *ids == "" && *names == "" && *dest == "" {
			return nil, nil
		}
		c := new(xray.Credentials)
		if *source != "" {
			var err error
			c, err = xray.ReadCredentials(*source, *tag)
			if err != nil {
				return nil, err
			}
		}
		if *uuid != "" {
			c.UUID = *uuid
		}
		if *names != "" {
			c.Names = strings.Split(*names, ",")
		}
		if *ids != "" {
			c.ShortIDs = strings.Split(*ids, ",")
		}
		if *dest != "" {
			c.Dest = *dest
		}
		return c, nil
	}
}

func (x xrayCLI) credentialSource() ([]string, error) {
	g := guide{x.out, x.ui, x.loc}
	src, err := g.line("凭证 JSON 文件、node:标签 或 backup:备份路径（回车取消）：")
	if err != nil || src == "" {
		return nil, err
	}
	args := []string{"--credentials", src}
	if strings.HasPrefix(src, "backup:") {
		tag, e := g.line("备份中的节点标签：")
		if e != nil {
			return nil, e
		}
		args = append(args, "--source-tag", tag)
	}
	return args, nil
}

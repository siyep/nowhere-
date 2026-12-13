package snell

import (
	"context"
	"errors"
	"fmt"
	"regexp"
	"strconv"
	"strings"
	"time"

	"github.com/siyep/nowhere-/core/internal/netdl"
)

const downloadOrigin = "https://dl.nssurge.com/snell/"
const notesOrigin = "https://kb.nssurge.com/surge-knowledge-base/release-notes/snell"

var releaseTag = regexp.MustCompile(`v[0-9]+\.[0-9]+\.[0-9]+(?:-[a-z0-9.]+|[a-z0-9]*)`)
var probeTag = regexp.MustCompile(`^v([0-9]+)\.([0-9]+)\.([0-9]+)(b|rc)?([0-9]*)$`)

func archiveURL(tag, arch string) string {
	return downloadOrigin + "snell-server-" + tag + "-linux-" + arch + ".zip"
}

type discoveredReleases struct {
	tags      []string
	reachable bool
	failed    int
	total     int
}

func discover(ctx context.Context, client *netdl.Client, arch, current string) ([]string, error) {
	notes := make(chan discoveredReleases, 1)
	go func() { notes <- readReleaseNotes(ctx, client, arch) }()
	var found []string
	reachable := false
	totalFailed, totalProbes := 0, 0
	probed := make(map[string]bool)
	base := current
	probeFrom := func(seed string, includeSelf bool) string {
		cur := seed
		for wave := range 4 {
			raw := candidates(cur)
			if wave == 0 && includeSelf && cur != "" {
				raw = append([]string{cur}, raw...)
			}
			var versions []string
			for _, v := range raw {
				if !probed[v] {
					probed[v] = true
					versions = append(versions, v)
				}
			}
			if len(versions) == 0 {
				break
			}
			results := probeBatch(ctx, client, versions, arch)
			reachable = reachable || results.reachable
			totalFailed += results.failed
			totalProbes += results.total
			found = append(found, results.tags...)
			next := latest(results.tags, supportedMajor, false)
			initial, _ := netdl.ParseVersion(cur)
			updated, err := netdl.ParseVersion(next)
			if err != nil || updated.Compare(initial) <= 0 {
				break
			}
			cur = next
		}
		return cur
	}
	base = probeFrom(base, base == baseline)
	fromPage := <-notes
	if kbLatest := latest(fromPage.tags, supportedMajor, false); kbLatest != "" {
		curVer, curErr := netdl.ParseVersion(base)
		kbVer, kbErr := netdl.ParseVersion(kbLatest)
		if kbErr == nil && (curErr != nil || kbVer.Compare(curVer) > 0) {
			probeFrom(kbLatest, false)
		}
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if !reachable && !fromPage.reachable {
		return nil, errors.New("unable to reach the Snell release sources")
	}
	all := append(found, fromPage.tags...)
	if !fromPage.reachable && totalFailed > 0 && len(all) == 0 {
		return nil, fmt.Errorf("Snell release probe incomplete (%d/%d requests failed) and release notes unreachable", totalFailed, totalProbes)
	}
	if fromPage.reachable && len(fromPage.tags) == 0 && totalFailed > 0 && len(found) == 0 {
		return nil, fmt.Errorf("Snell release notes yielded no matching package and %d/%d probe requests failed", totalFailed, totalProbes)
	}
	return all, nil
}

func readReleaseNotes(ctx context.Context, client *netdl.Client, arch string) discoveredReleases {
	link := regexp.MustCompile(`snell-server-(` + releaseTag.String() + `)-linux-` + regexp.QuoteMeta(arch) + `\.zip`)
	result := discoveredReleases{}
	for _, address := range []string{notesOrigin + ".md", notesOrigin} {
		wait, cancel := context.WithTimeout(ctx, 16*time.Second)
		page, err := client.Read(wait, address, 2<<20)
		cancel()
		if err != nil {
			continue
		}
		result.reachable = true
		for _, match := range link.FindAllSubmatch(page, -1) {
			result.tags = append(result.tags, string(match[1]))
		}
		if len(result.tags) > 0 {
			break
		}
	}
	return result
}

func candidates(current string) []string {
	groups := probeTag.FindStringSubmatch(current)
	if groups == nil {
		return nil
	}
	parts := make([]int, 3)
	for i, value := range groups[1:4] {
		n, err := strconv.ParseUint(value, 10, 16)
		if err != nil {
			return nil
		}
		parts[i] = int(n)
	}
	major, minor, patch := parts[0], parts[1], parts[2]
	stage, counter := groups[4], 0
	if groups[5] != "" {
		n, err := strconv.ParseUint(groups[5], 10, 16)
		if err != nil {
			return nil
		}
		counter = int(n)
	}
	var tags []string
	seen := make(map[string]bool)
	add := func(major, minor, patch int, suffix string) {
		tag := fmt.Sprintf("v%d.%d.%d%s", major, minor, patch, suffix)
		if seen[tag] {
			return
		}
		seen[tag] = true
		tags = append(tags, tag)
	}
	switch stage {
	case "b":
		for step := 1; step <= 8; step++ {
			add(major, minor, patch, "b"+strconv.Itoa(counter+step))
		}
		add(major, minor, patch, "rc")
		for n := 1; n <= 5; n++ {
			add(major, minor, patch, "rc"+strconv.Itoa(n))
		}
		for _, suffix := range []string{"b1", "b2", "rc", "rc1"} {
			add(major, minor, patch+1, suffix)
		}
	case "rc":
		if counter == 0 {
			add(major, minor, patch, "rc1")
		}
		for step := 1; step <= 4; step++ {
			add(major, minor, patch, "rc"+strconv.Itoa(max(counter, 1)+step))
		}
		for _, suffix := range []string{"b1", "b2", "rc", "rc1"} {
			add(major, minor, patch+1, suffix)
		}
	default:
		add(major, minor, patch+1, "b1")
		add(major, minor, patch+1, "b2")
		add(major, minor, patch+1, "b3")
		add(major, minor, patch+1, "rc")
		add(major, minor, patch+1, "rc1")
		patch++
	}
	for n := 0; n < 4; n++ {
		add(major, minor, patch+n, "")
	}
	for _, suffix := range []string{"b1", "b2", "rc", "rc1", ""} {
		add(major, minor+1, 0, suffix)
		add(major+1, 0, 0, suffix)
	}
	return tags
}

func probeBatch(ctx context.Context, client *netdl.Client, versions []string, arch string) discoveredReleases {
	type checked struct {
		tag                string
		present, reachable bool
	}
	responses := make(chan checked, len(versions))
	slots := make(chan struct{}, 8)
	for _, version := range versions {
		go func() {
			select {
			case slots <- struct{}{}:
				defer func() { <-slots }()
			case <-ctx.Done():
				responses <- checked{}
				return
			}
			wait, cancel := context.WithTimeout(ctx, 8*time.Second)
			defer cancel()
			found, err := client.Head(wait, archiveURL(version, arch))
			responses <- checked{version, found, err == nil}
		}()
	}
	var result discoveredReleases
	for range versions {
		item := <-responses
		result.total++
		result.reachable = result.reachable || item.reachable
		if !item.reachable {
			result.failed++
		}
		if item.present {
			result.tags = append(result.tags, item.tag)
		}
	}
	return result
}

func isPrereleaseTag(tag string) bool {
	trimmed := strings.TrimPrefix(tag, "v")
	return strings.ContainsAny(trimmed, "-abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ")
}

func latest(tags []string, major uint32, stable bool) string {
	var best netdl.Version
	var choice string
	for _, tag := range tags {
		version, err := netdl.ParseVersion(tag)
		if err != nil || version.Major() != major {
			continue
		}
		if stable && isPrereleaseTag(tag) {
			continue
		}
		if choice == "" || version.Compare(best) > 0 {
			best, choice = version, tag
		}
	}
	return choice
}

func newerMajor(tags []string) string {
	var best netdl.Version
	var result string
	for _, tag := range tags {
		version, err := netdl.ParseVersion(tag)
		if err == nil && version.Major() > supportedMajor && (result == "" || version.Compare(best) > 0) {
			best, result = version, tag
		}
	}
	return result
}

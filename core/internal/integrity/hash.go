package integrity

import (
	"crypto/sha256"
	"encoding/hex"
	"errors"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

type FileDigest string

func Hash(path string) (FileDigest, error) {
	f, e := os.Open(path)
	if e != nil {
		return "", e
	}
	defer f.Close()
	h := sha256.New()
	if _, e = io.Copy(h, f); e != nil {
		return "", e
	}
	return FileDigest(hex.EncodeToString(h.Sum(nil))), nil
}

var dgst = regexp.MustCompile(`(?i)^SHA(?:2-)?256\s*(?:\(([^)]+)\))?\s*[:=]?\s+([a-f0-9]{64})$`)
var mismatch = errors.New("SHA-256 mismatch or missing trusted checksum")

func VerifyChecksumFile(path, listing string) error {
	var want string
	for line := range strings.SplitSeq(strings.TrimSpace(listing), "\n") {
		line = strings.TrimSpace(line)
		fields := strings.Fields(line)
		digest := ""
		switch {
		case dgst.MatchString(line):
			a := dgst.FindStringSubmatch(line)
			if a[1] == "" || a[1] == filepath.Base(path) {
				digest = a[2]
			}
		case len(fields) == 2 && strings.TrimPrefix(fields[1], "*") == filepath.Base(path):
			digest = fields[0]
		case len(fields) == 1 && !strings.Contains(strings.TrimSpace(listing), "\n"):
			digest = fields[0]
		}
		if digest == "" {
			continue
		}
		if len(digest) != 64 || want != "" && !strings.EqualFold(want, digest) {
			return mismatch
		}
		want = strings.ToLower(digest)
	}
	if want == "" {
		return mismatch
	}
	got, e := Hash(path)
	if e != nil {
		return e
	}
	if string(got) != want {
		return mismatch
	}
	return nil
}
func SnellLock() (string, error) {
	const p = "/etc/adam/snell.sha256"
	st, e := os.Lstat(p)
	if os.IsNotExist(e) {
		return "", nil
	}
	if e != nil || st.Mode() != 0600 || st.Size() > 128 {
		return "", mismatch
	}
	b, err := os.ReadFile(p)
	sum := strings.TrimSpace(string(b))
	if _, bad := hex.DecodeString(sum); err != nil || bad != nil || len(sum) != 64 {
		return "", mismatch
	}
	return sum, nil
}

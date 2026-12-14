package fleet

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"encoding/xml"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"os"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"
)

type Store struct {
	Account, Bucket, Prefix, Access, Secret, Passphrase string
	Keep                                                int
	Transport                                           http.RoundTripper `json:"-"`
}

var objectRE = regexp.MustCompile("^[a-zA-Z0-9_-]{1,63}/[0-9]{8}T[0-9]{6}Z-[a-f0-9]{16}\\.tgz\\.gcm$")

func Settings(file string) (Store, error) {
	s := Store{Prefix: "adam", Keep: 7}
	if file != "" {
		if e := ReadPrivate(file, &s); e != nil {
			return Store{}, e
		}
	}
	for k, p := range map[string]*string{"R2_ACCOUNT_ID": &s.Account, "R2_ACCESS_KEY_ID": &s.Access, "R2_SECRET_ACCESS_KEY": &s.Secret, "R2_BUCKET": &s.Bucket, "R2_PREFIX": &s.Prefix, "ADAM_BACKUP_PASSPHRASE": &s.Passphrase} {
		if v := os.Getenv(k); v != "" {
			*p = v
		}
	}
	if v := os.Getenv("R2_KEEP"); v != "" {
		s.Keep, _ = strconv.Atoi(v)
	}
	if !regexp.MustCompile("^[a-f0-9]{32}$").MatchString(s.Account) || !regexp.MustCompile("^[a-z0-9][a-z0-9-]{1,61}[a-z0-9]$").MatchString(s.Bucket) || !simple.MatchString(s.Access) || s.Secret == "" || len(s.Passphrase) < 16 || s.Keep < 1 {
		return Store{}, errors.New("invalid R2 settings or missing passphrase (16+ bytes)")
	}
	s.Prefix = cleanPrefix(s.Prefix)
	if s.Prefix == "" {
		return Store{}, errors.New("empty R2 prefix")
	}
	for _, seg := range strings.Split(s.Prefix, "/") {
		if !simple.MatchString(seg) {
			return Store{}, errors.New("invalid R2 prefix")
		}
	}
	return s, nil
}
func cleanPrefix(v string) string {
	return strings.Join(strings.FieldsFunc(v, func(r rune) bool { return r == '/' }), "/")
}
func (s Store) prefix() string {
	if v := cleanPrefix(s.Prefix); v != "" {
		return v + "/"
	}
	return ""
}
func mac(k []byte, v string) []byte {
	h := hmac.New(sha256.New, k)
	h.Write([]byte(v))
	return h.Sum(nil)
}
func (s Store) request(method, obj string, q url.Values, file *os.File) (io.ReadCloser, error) {
	h := sha256.New()
	var data io.Reader
	var size int64
	if file != nil {
		var e error
		size, e = file.Seek(0, io.SeekEnd)
		if e != nil {
			return nil, e
		}
		if _, e = io.Copy(h, io.NewSectionReader(file, 0, size)); e != nil {
			return nil, e
		}
		data = io.NewSectionReader(file, 0, size)
	}
	path := "/" + s.Bucket
	if obj != "" {
		if !objectRE.MatchString(obj) {
			return nil, errors.New("invalid backup key")
		}
		path += "/" + s.prefix() + obj
	}
	req, e := http.NewRequest(method, "https://"+s.Account+".r2.cloudflarestorage.com"+path, data)
	if e != nil {
		return nil, e
	}
	req.URL.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
	date := time.Now().UTC().Format("20060102T150405Z")
	req.ContentLength = size
	hash := fmt.Sprintf("%x", h.Sum(nil))
	req.Header.Set("X-Amz-Date", date)
	req.Header.Set("X-Amz-Content-Sha256", hash)
	headers := "host;x-amz-content-sha256;x-amz-date"
	canonical := strings.Join([]string{method, path, req.URL.RawQuery, "host:" + req.URL.Host + "\nx-amz-content-sha256:" + hash + "\nx-amz-date:" + date + "\n", headers, hash}, "\n")
	scope := date[:8] + "/auto/s3/aws4_request"
	key := []byte("AWS4" + s.Secret)
	for _, part := range strings.Split(scope, "/") {
		key = mac(key, part)
	}
	sig := mac(key, fmt.Sprintf("AWS4-HMAC-SHA256\n%s\n%s\n%x", date, scope, sha256.Sum256([]byte(canonical))))
	req.Header.Set("Authorization", fmt.Sprintf("AWS4-HMAC-SHA256 Credential=%s/%s, SignedHeaders=%s, Signature=%x", s.Access, scope, headers, sig))
	client := http.Client{Transport: s.Transport, Timeout: 5 * time.Minute, CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse }}
	res, e := client.Do(req)
	if e != nil {
		return nil, errors.New("R2 connection failed")
	}
	if res.StatusCode/100 != 2 {
		defer res.Body.Close()
		var reason struct{ Code, Message string }
		_ = xml.NewDecoder(io.LimitReader(res.Body, 8192)).Decode(&reason)
		msg := strings.Join(strings.Fields(reason.Code+" "+reason.Message), " ")
		for _, v := range []string{s.Access, s.Secret, s.Passphrase} {
			if v != "" {
				msg = strings.ReplaceAll(msg, v, "[redacted]")
			}
		}
		return nil, fmt.Errorf("R2 HTTP %d: %.300q", res.StatusCode, msg)
	}
	return res.Body, nil
}

func (s Store) List(name string) ([]string, error) {
	if !simple.MatchString(name) {
		return nil, errors.New("invalid backup node")
	}
	prefix := s.prefix() + name + "/"
	q := url.Values{"list-type": {"2"}, "prefix": {prefix}}
	var keys []string
	seen := map[string]bool{}
	for {
		b, e := s.request("GET", "", q, nil)
		if e != nil {
			return nil, e
		}
		var page struct {
			Keys                  []string `xml:"Contents>Key"`
			NextContinuationToken string
			IsTruncated           bool
		}
		e = xml.NewDecoder(b).Decode(&page)
		b.Close()
		if e != nil {
			return nil, errors.New("invalid R2 listing")
		}
		for _, k := range page.Keys {
			obj := strings.TrimPrefix(k, s.prefix())
			if strings.HasPrefix(k, prefix) && objectRE.MatchString(obj) {
				keys = append(keys, obj)
			}
		}
		if !page.IsTruncated {
			break
		}
		if page.NextContinuationToken == "" || seen[page.NextContinuationToken] {
			return nil, errors.New("invalid R2 pagination")
		}
		seen[page.NextContinuationToken] = true
		q.Set("continuation-token", page.NextContinuationToken)
	}
	sort.Sort(sort.Reverse(sort.StringSlice(keys)))
	return keys, nil
}

func (s Store) aead(salt []byte) (cipher.AEAD, error) {
	k, e := pbkdf2.Key(sha256.New, s.Passphrase, salt, 600000, 32)
	if e != nil {
		return nil, e
	}
	block, e := aes.NewCipher(k)
	if e != nil {
		return nil, e
	}
	return cipher.NewGCMWithRandomNonce(block)
}
func (s Store) Upload(name string, archive io.Reader) (string, error) {
	salt := make([]byte, 16)
	if _, e := rand.Read(salt); e != nil {
		return "", e
	}
	obj := fmt.Sprintf("%s/%s-%x.tgz.gcm", name, time.Now().UTC().Format("20060102T150405Z"), salt[:8])
	a, e := s.aead(salt)
	if e != nil {
		return "", e
	}
	dir, e := os.MkdirTemp("", "adam-r2-*")
	if e != nil {
		return "", e
	}
	defer os.RemoveAll(dir)
	f, e := os.CreateTemp(dir, "*.gcm")
	if e != nil {
		return "", e
	}

	defer f.Close()
	if _, e = f.Write(append([]byte{version}, salt...)); e != nil {
		return "", e
	}
	if e = sealFrames(a, obj, archive, f); e != nil {
		return "", e
	}
	body, e := s.request("PUT", obj, nil, f)
	if e != nil {
		return "", e
	}
	body.Close()
	keys, e := s.List(name)
	if e != nil {
		return obj, e
	}
	left := s.Keep - 1
	for _, k := range keys {
		if k == obj {
			continue
		}
		if left > 0 {
			left--
			continue
		}
		body, e := s.request("DELETE", k, nil, nil)
		if e != nil {
			return obj, e
		}
		body.Close()
	}
	return obj, nil
}

// v1: version, 16-byte salt, then length-prefixed independently authenticated
// frames. An authenticated empty frame commits the stream against truncation.
const version byte = 1
const frameSize = 1 << 20
const archiveLimit = 512 << 20

var tooLarge = errors.New("fleet archive exceeds 512 MiB")

type archiveWriter struct {
	w    io.Writer
	left int64
}

func (w *archiveWriter) Write(b []byte) (int, error) {
	if int64(len(b)) > w.left {
		return 0, tooLarge
	}
	n, e := w.w.Write(b)
	w.left -= int64(n)
	return n, e
}
func ArchiveWriter(w io.Writer) io.Writer { return &archiveWriter{w, archiveLimit} }

func aad(obj string, seq uint64) []byte {
	node, _, _ := strings.Cut(obj, "/")
	return binary.BigEndian.AppendUint64(append([]byte{version}, node+"\x00"+obj...), seq)
}
func sealFrames(a cipher.AEAD, obj string, r io.Reader, w io.Writer) error {
	buf := make([]byte, frameSize)
	for seq := uint64(0); ; seq++ {
		n, e := io.ReadFull(r, buf)
		if e != nil && e != io.EOF && e != io.ErrUnexpectedEOF {
			return e
		}
		if seq >= archiveLimit/frameSize && n != 0 {
			return tooLarge
		}
		b := a.Seal(nil, nil, buf[:n], aad(obj, seq))
		if e = binary.Write(w, binary.BigEndian, uint32(len(b))); e != nil {
			return e
		}
		if _, e = w.Write(b); e != nil {
			return e
		}
		if n == 0 {
			return nil
		}
	}
}
func (s Store) Download(obj string, out io.Writer) error {
	r, e := s.request("GET", obj, nil, nil)
	if e != nil {
		return e
	}
	defer r.Close()
	var header [17]byte
	if _, e = io.ReadFull(r, header[:]); e != nil || header[0] != version {
		return errors.New("invalid backup version")
	}
	a, e := s.aead(header[1:])
	if e != nil {
		return e
	}
	out = ArchiveWriter(out)
	buf := make([]byte, frameSize+a.Overhead())
	for seq := uint64(0); ; seq++ {
		if seq > archiveLimit/frameSize {
			return tooLarge
		}
		var size uint32
		if e = binary.Read(r, binary.BigEndian, &size); e != nil || size > uint32(len(buf)) || size < uint32(a.Overhead()) {
			return errors.New("invalid or truncated backup frame")
		}
		if _, e = io.ReadFull(r, buf[:size]); e != nil {
			return e
		}
		plain, e := a.Open(nil, nil, buf[:size], aad(obj, seq))
		if e != nil {
			return e
		}
		if len(plain) == 0 {
			if _, e = io.ReadFull(r, buf[:1]); e != io.EOF {
				return errors.New("unexpected backup suffix")
			}
			return nil
		}
		if _, e = out.Write(plain); e != nil {
			return e
		}
	}
}

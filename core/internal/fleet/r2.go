package fleet

import (
	"bytes"
	"crypto/aes"
	"crypto/cipher"
	"crypto/hmac"
	"crypto/pbkdf2"
	"crypto/rand"
	"crypto/sha256"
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
	for _, seg := range strings.Split(s.Prefix, "/") {
		if !simple.MatchString(seg) {
			return Store{}, errors.New("invalid R2 prefix")
		}
	}
	return s, nil
}
func mac(k []byte, v string) []byte {
	h := hmac.New(sha256.New, k)
	h.Write([]byte(v))
	return h.Sum(nil)
}
func (s Store) request(method, obj string, q url.Values, b []byte) ([]byte, error) {
	path := "/" + s.Bucket
	if obj != "" {
		if !objectRE.MatchString(obj) {
			return nil, errors.New("invalid backup key")
		}
		path += "/" + s.Prefix + "/" + obj
	}
	req, e := http.NewRequest(method, "https://"+s.Account+".r2.cloudflarestorage.com"+path, bytes.NewReader(b))
	if e != nil {
		return nil, e
	}
	req.URL.RawQuery = strings.ReplaceAll(q.Encode(), "+", "%20")
	date := time.Now().UTC().Format("20060102T150405Z")
	hash := fmt.Sprintf("%x", sha256.Sum256(b))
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
	defer res.Body.Close()
	if res.StatusCode/100 != 2 {
		return nil, fmt.Errorf("R2 HTTP %d", res.StatusCode)
	}
	data, e := io.ReadAll(io.LimitReader(res.Body, Limit+1025))
	if e != nil || len(data) > Limit+1024 {
		return nil, errors.New("invalid R2 response")
	}
	return data, nil
}

func (s Store) List(name string) ([]string, error) {
	if !simple.MatchString(name) {
		return nil, errors.New("invalid backup node")
	}
	prefix := s.Prefix + "/" + name + "/"
	q := url.Values{"list-type": {"2"}, "prefix": {prefix}}
	var keys []string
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
		if xml.Unmarshal(b, &page) != nil {
			return nil, errors.New("invalid R2 listing")
		}
		for _, k := range page.Keys {
			obj := strings.TrimPrefix(k, s.Prefix+"/")
			if strings.HasPrefix(k, prefix) && objectRE.MatchString(obj) {
				keys = append(keys, obj)
			}
		}
		if !page.IsTruncated {
			break
		}
		if page.NextContinuationToken == "" || page.NextContinuationToken == q.Get("continuation-token") {
			return nil, errors.New("invalid R2 pagination")
		}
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
func (s Store) Upload(name string, archive []byte) (string, error) {
	salt := make([]byte, 16)
	if _, e := rand.Read(salt); e != nil {
		return "", e
	}
	obj := fmt.Sprintf("%s/%s-%x.tgz.gcm", name, time.Now().UTC().Format("20060102T150405Z"), salt[:8])
	a, e := s.aead(salt)
	if e != nil {
		return "", e
	}
	data := a.Seal(salt, nil, archive, []byte(obj))
	if _, e = s.request("PUT", obj, nil, data); e != nil {
		return "", e
	}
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
		if _, e = s.request("DELETE", k, nil, nil); e != nil {
			return obj, e
		}
	}
	return obj, nil
}
func (s Store) Download(obj string) ([]byte, error) {
	b, e := s.request("GET", obj, nil, nil)
	if e != nil {
		return nil, e
	}
	if len(b) < 44 {
		return nil, errors.New("truncated backup")
	}
	a, e := s.aead(b[:16])
	if e != nil {
		return nil, e
	}
	return a.Open(nil, nil, b[16:], []byte(obj))
}

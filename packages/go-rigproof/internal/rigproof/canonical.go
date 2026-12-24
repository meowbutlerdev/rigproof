package rigproof

import (
	"bytes"
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"strings"
	"time"
)

// CanonicalJSONBytes serializes any JSON-compatible value with sorted object keys,
// no extra whitespace, and without HTML escaping, matching RigProof Spec v1.
func CanonicalJSONBytes(v any) ([]byte, error) {
	// Round-trip through json.Decoder with UseNumber so structs become sorted map[string]any.
	raw, err := json.Marshal(v)
	if err != nil {
		return nil, err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return nil, err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	if err := enc.Encode(generic); err != nil {
		return nil, err
	}
	// json.Encoder.Encode appends a trailing newline; strip it for canonical payload.
	return bytes.TrimSuffix(buf.Bytes(), []byte("\n")), nil
}

// PrettyJSONString formats any value with 2-space indentation and sorted keys.
func PrettyJSONString(v any) (string, error) {
	raw, err := json.Marshal(v)
	if err != nil {
		return "", err
	}
	dec := json.NewDecoder(bytes.NewReader(raw))
	dec.UseNumber()
	var generic any
	if err := dec.Decode(&generic); err != nil {
		return "", err
	}
	var buf bytes.Buffer
	enc := json.NewEncoder(&buf)
	enc.SetEscapeHTML(false)
	enc.SetIndent("", "  ")
	if err := enc.Encode(generic); err != nil {
		return "", err
	}
	return buf.String(), nil
}

func SHA256Hex(data []byte) string {
	sum := sha256.Sum256(data)
	return hex.EncodeToString(sum[:])
}

func SHA256File(path string) (int64, string, error) {
	data, err := os.ReadFile(path)
	if err != nil {
		return 0, "", err
	}
	return int64(len(data)), SHA256Hex(data), nil
}

func HMACSHA256Hex(key, msg []byte) string {
	mac := hmac.New(sha256.New, key)
	mac.Write(msg)
	return hex.EncodeToString(mac.Sum(nil))
}

func TimingSafeEqualHex(a, b string) bool {
	ab := []byte(strings.ToLower(a))
	bb := []byte(strings.ToLower(b))
	if len(ab) != len(bb) {
		return false
	}
	return subtle.ConstantTimeCompare(ab, bb) == 1
}

func UTCNowISO8601() string {
	return time.Now().UTC().Format("2006-01-02T15:04:05.000Z")
}

func GenerateRunID() string {
	var b [4]byte
	_, _ = rand.Read(b[:])
	now := time.Now().UTC()
	return fmt.Sprintf("%s%06d_%s", now.Format("20060102T150405"), now.Nanosecond()/1000, hex.EncodeToString(b[:]))
}

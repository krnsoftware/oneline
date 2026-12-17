package main

import (
	"bufio"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"regexp"
	"sort"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"
)

const maxMemoBytes = 16384
const maxRecordBytes = 8 << 20

var jst = time.FixedZone("JST", 9*3600)
var memoID = regexp.MustCompile(`^[0-9a-f]{16}$`)
var timePrefix = regexp.MustCompile(`^([0-9]{4})-([0-9]{2})-([0-9]{2})T([0-9]{2}):([0-9]{2}):([0-9]{2})`)
var errNotFound = errors.New("memo not found")
var errConflict = errors.New("memo changed; reload before updating")
var errEmpty = errors.New("memo empty")

type Event struct {
	Time   string
	ID     string
	Action string
	Body   string
}
type Version struct {
	Time, Label, Action, Body string
	Current                   bool
}
type Memo struct {
	Time            string  `json:"time"`
	ID              string  `json:"id"`
	Body            string  `json:"memo"`
	Revision        string  `json:"revision"`
	Original        string  `json:"-"`
	Deleted         bool    `json:"-"`
	HistoricalMatch bool    `json:"-"`
	Events          []Event `json:"-"`
}
type Search struct {
	Query            string
	History, Deleted bool
	Limit, Offset    int
}
type Store struct{ root string }

func nowString() string { return time.Now().In(jst).Format(time.RFC3339) }
func randomHex(n int) (string, error) {
	b := make([]byte, n)
	if _, e := rand.Read(b); e != nil {
		return "", e
	}
	return hex.EncodeToString(b), nil
}
func digest(s string) string { h := sha256.Sum256([]byte(s)); return hex.EncodeToString(h[:]) }
func oneLine(s string) string {
	return strings.Trim(strings.NewReplacer("\r\n", " ", "\r", " ", "\n", " ", "\t", " ").Replace(s), "\x00\t\n\v\f\r ")
}
func validateBody(s string) (string, error) {
	s = oneLine(s)
	if s == "" {
		return "", errEmpty
	}
	if len(s) > maxMemoBytes || !utf8.ValidString(s) || strings.ContainsRune(s, 0) {
		return "", errors.New("invalid or too large memo")
	}
	return s, nil
}
func displayTime(t string) string {
	m := timePrefix.FindStringSubmatch(t)
	if m == nil {
		return t
	}
	return m[1] + "-" + m[2] + "-" + m[3] + " " + m[4] + ":" + m[5]
}
func inlineTime(t string) string {
	m := timePrefix.FindStringSubmatch(t)
	if m == nil {
		return t
	}
	return m[1] + "/" + m[2] + "/" + m[3] + " " + m[4] + ":" + m[5] + ":" + m[6]
}
func lock(path string, exclusive bool, fn func() error) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_RDWR|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	if e = checkPrivate(path, false); e != nil {
		return e
	}
	mode := syscall.LOCK_SH
	if exclusive {
		mode = syscall.LOCK_EX
	}
	if e = syscall.Flock(int(f.Fd()), mode); e != nil {
		return e
	}
	defer syscall.Flock(int(f.Fd()), syscall.LOCK_UN)
	return fn()
}
func (s Store) locked(write bool, fn func() error) error {
	return lock(filepath.Join(s.root, "private", "store.lock"), write, fn)
}
func readLines(path string) ([]string, error) {
	if e := checkPrivate(path, false); e != nil {
		return nil, e
	}
	f, e := os.Open(path)
	if e != nil {
		return nil, e
	}
	defer f.Close()
	sc := bufio.NewScanner(f)
	sc.Buffer(make([]byte, 4096), maxRecordBytes)
	var lines []string
	for sc.Scan() {
		if !utf8.Valid(sc.Bytes()) {
			return nil, errors.New("invalid UTF-8 in memo log")
		}
		lines = append(lines, sc.Text())
	}
	return lines, sc.Err()
}
func appendLine(path, line string) error {
	f, e := os.OpenFile(path, os.O_CREATE|os.O_APPEND|os.O_WRONLY|syscall.O_NOFOLLOW, 0600)
	if e != nil {
		return e
	}
	defer f.Close()
	if e = checkPrivate(path, false); e != nil {
		return e
	}
	if _, e = io.WriteString(f, line+"\n"); e != nil {
		return e
	}
	return f.Sync()
}
func (s Store) events() (map[string][]Event, error) {
	res := map[string][]Event{}
	p := filepath.Join(s.root, "edits", "edits.txt")
	lines, e := readLines(p)
	if os.IsNotExist(e) {
		return res, nil
	}
	if e != nil {
		return nil, e
	}
	for _, l := range lines {
		p := strings.SplitN(l, "\t", 4)
		if len(p) < 3 || !memoID.MatchString(p[1]) || (p[2] != "E" && p[2] != "D" && p[2] != "R") {
			continue
		}
		body := ""
		if len(p) == 4 {
			body = p[3]
		}
		res[p[1]] = append(res[p[1]], Event{p[0], p[1], p[2], body})
	}
	return res, nil
}
func apply(m Memo, events []Event) Memo {
	m.Original = m.Body
	m.Events = events
	for _, ev := range events {
		switch ev.Action {
		case "E":
			m.Body = ev.Body
		case "D":
			m.Deleted = true
		case "R":
			m.Deleted = false
		}
	}
	b, _ := json.Marshal(struct {
		Time, ID, Original string
		Events             []Event
	}{m.Time, m.ID, m.Original, events})
	m.Revision = digest(string(b))
	return m
}
func (s Store) scan(f func(Memo) bool) error {
	ev, e := s.events()
	if e != nil {
		return e
	}
	dir := filepath.Join(s.root, "data")
	entries, e := os.ReadDir(dir)
	if e != nil {
		return e
	}
	var names []string
	for _, entry := range entries {
		if strings.HasSuffix(entry.Name(), ".txt") {
			names = append(names, entry.Name())
		}
	}
	sort.Sort(sort.Reverse(sort.StringSlice(names)))
	for _, name := range names {
		lines, e := readLines(filepath.Join(dir, name))
		if e != nil {
			return e
		}
		for i := len(lines) - 1; i >= 0; i-- {
			p := strings.SplitN(lines[i], "\t", 3)
			if len(p) != 3 || !memoID.MatchString(p[1]) {
				continue
			}
			if !f(apply(Memo{Time: p[0], ID: p[1], Body: p[2]}, ev[p[1]])) {
				return nil
			}
		}
	}
	return nil
}
func matchAll(text string, words []string) bool {
	text = strings.ToLower(text)
	for _, w := range words {
		if !strings.Contains(text, w) {
			return false
		}
	}
	return true
}
func matching(m Memo, q Search) (Memo, bool) {
	if m.Deleted && !q.Deleted {
		return m, false
	}
	words := strings.Fields(strings.ReplaceAll(strings.ToLower(q.Query), ",", " "))
	current := len(words) == 0 || (!m.Deleted && matchAll(m.Body+" "+m.Time+" "+inlineTime(m.Time), words))
	if !current && q.History && len(words) > 0 {
		m.HistoricalMatch = matchAll(m.Original, words)
		if !m.HistoricalMatch {
			for _, ev := range m.Events {
				if ev.Action == "E" && matchAll(ev.Body, words) {
					m.HistoricalMatch = true
					break
				}
			}
		}
	}
	return m, current || m.HistoricalMatch
}
func (s Store) list(q Search) (out []Memo, e error) {
	out = []Memo{}
	skip := q.Offset
	e = s.locked(false, func() error {
		return s.scan(func(m Memo) bool {
			m, ok := matching(m, q)
			if !ok {
				return true
			}
			if skip > 0 {
				skip--
				return true
			}
			out = append(out, m)
			return len(out) < q.Limit
		})
	})
	return
}
func (s Store) lookup(id string) (m Memo, e error) {
	if !memoID.MatchString(id) {
		return m, errNotFound
	}
	e = s.scan(func(x Memo) bool {
		if x.ID == id {
			m = x
			return false
		}
		return true
	})
	if e == nil && m.ID == "" {
		e = errNotFound
	}
	return
}
func (s Store) get(id string) (m Memo, e error) {
	e = s.locked(false, func() error { m, e = s.lookup(id); return e })
	return
}
func (s Store) append(body string) (m Memo, e error) {
	body, e = validateBody(body)
	if e != nil {
		return
	}
	e = s.locked(true, func() error {
		id, e := randomHex(8)
		if e != nil {
			return e
		}
		t := nowString()
		m = apply(Memo{Time: t, ID: id, Body: body}, nil)
		return appendLine(filepath.Join(s.root, "data", t[:7]+".txt"), t+"\t"+id+"\t"+body)
	})
	return
}
func (s Store) change(id, action, body, expected string) (m Memo, e error) {
	if !memoID.MatchString(id) {
		return m, errNotFound
	}
	if action == "E" {
		body, e = validateBody(body)
		if e != nil {
			return m, e
		}
	} else if action == "D" || action == "R" {
		body = ""
	} else {
		return m, errors.New("invalid action")
	}
	e = s.locked(true, func() error {
		current, e := s.lookup(id)
		if e != nil {
			return e
		}
		if expected != "" && current.Revision != expected {
			return errConflict
		}
		if (current.Deleted && action != "R") || (!current.Deleted && action == "R") {
			return errConflict
		}
		ev := Event{nowString(), id, action, body}
		if e = appendLine(filepath.Join(s.root, "edits", "edits.txt"), fmt.Sprintf("%s\t%s\t%s\t%s", ev.Time, id, action, body)); e != nil {
			return e
		}
		m = apply(Memo{Time: current.Time, ID: id, Body: current.Original}, append(current.Events, ev))
		return nil
	})
	return
}
func versions(m Memo) []Version {
	if len(m.Events) == 0 {
		return nil
	}
	body := m.Original
	v := []Version{{m.Time, "作成", "C", body, false}}
	for _, ev := range m.Events {
		switch ev.Action {
		case "E":
			body = ev.Body
			v = append(v, Version{ev.Time, "修正", "E", body, false})
		case "D":
			v = append(v, Version{ev.Time, "削除", "D", "", false})
		case "R":
			v = append(v, Version{ev.Time, "復活", "R", body, false})
		}
	}
	for i, j := 0, len(v)-1; i < j; i, j = i+1, j-1 {
		v[i], v[j] = v[j], v[i]
	}
	v[0].Current = true
	if v[0].Action != "D" && v[0].Action != "R" {
		v[0].Label = "現在"
	}
	return v
}

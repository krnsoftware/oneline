// Package store preserves the v0.1.1 append-only oneline file format.
// A single private lock serializes reads and writes by all CGI processes.
package store

import (
	"bufio"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"regexp"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"

	"oneline/internal/files"
)

const MaxMemoBytes=16384
const PageSize=100
var ErrInvalid=errors.New("invalid memo or arguments")
var ErrNotFound=errors.New("memo not found")
var ErrState=errors.New("memo state does not permit operation")
var monthName=regexp.MustCompile(`^[0-9]{4}-[0-9]{2}\.txt$`)
var jst=time.FixedZone("JST",9*60*60)
type Store struct {data, edits, lock string; now func()time.Time}
type Event struct {Time string `json:"time"`; Action string `json:"action"`; Body string `json:"body,omitempty"`}
type Memo struct {
	ID string `json:"id"`
	Time string `json:"time"`
	Body string `json:"body"`
	Original string `json:"original,omitempty"`
	Deleted bool `json:"deleted"`
	History []Event `json:"history,omitempty"`
	HistoricalMatch bool `json:"historical_match,omitempty"`
}
type Query struct {Text string; History,Deleted bool; Offset,Limit int}
func Open(root string)(*Store,error){
	if !filepath.IsAbs(root){return nil,errors.New("absolute data root required")}
	for _,p:=range []string{root,filepath.Join(root,"data"),filepath.Join(root,"edits"),filepath.Join(root,"private")}{
		if e:=files.PrivateDir(p);e!=nil{return nil,e}
	}
	return &Store{data:filepath.Join(root,"data"),edits:filepath.Join(root,"edits","edits.txt"),lock:filepath.Join(root,"private",".store.lock"),now:time.Now},nil
}
func Normal(s string) string {
	s=strings.ReplaceAll(s,"\r\n"," ")
	s=strings.NewReplacer("\r"," ","\n"," ","\t"," ").Replace(s)
	return strings.TrimSpace(s)
}
func ValidID(s string) bool{return files.Hex(s,8)}
func validBody(s string) bool{return s!=""&&len(s)<=MaxMemoBytes&&utf8.ValidString(s)&&!strings.ContainsRune(s,0)}
func validTime(s string) bool{_,e:=time.Parse(time.RFC3339,s);return e==nil}
func (s *Store) stamp() string{return s.now().In(jst).Format(time.RFC3339)}
func readLines(path string,fn func(string)error)error{
	f,e:=files.OpenPrivate(path,os.O_RDONLY)
	if e!=nil{return e}
	defer f.Close()
	st,e:=f.Stat();if e!=nil{return e};if st.Size()>0{var tail [1]byte;if _,e=f.ReadAt(tail[:],st.Size()-1);e!=nil{return e};if tail[0]!='\n'{return errors.New("unterminated record")}}
	sc:=bufio.NewScanner(f)
	// Permit legacy records which may be larger than new input limits.
	sc.Buffer(make([]byte,4096),1<<20)
	for sc.Scan(){if e=fn(sc.Text());e!=nil{return e}}
	return sc.Err()
}
func (s *Store) walk(visit func(Memo)bool)error{
	history:=map[string][]Event{}
	e:=readLines(s.edits,func(l string)error{
		a:=strings.SplitN(l,"\t",4)
		if len(a)<3||!validTime(a[0])||!ValidID(a[1])||(a[2]!="E"&&a[2]!="D"&&a[2]!="R"){return fmt.Errorf("invalid edit record")}
		b:="";if len(a)==4{b=a[3]}
		if !utf8.ValidString(b) || (a[2]=="E"&&b=="") {return errors.New("invalid edit body")}
		history[a[1]]=append(history[a[1]],Event{a[0],a[2],b})
		return nil
	})
	if e!=nil&&!os.IsNotExist(e){return e}
	entries,e:=os.ReadDir(s.data);if e!=nil{return e}
	seen:=map[string]bool{}
	for i:=len(entries)-1;i>=0;i--{
		entry:=entries[i]
		if !monthName.MatchString(entry.Name()){continue}
		var month []Memo
		e=readLines(filepath.Join(s.data,entry.Name()),func(l string)error{
			a:=strings.SplitN(l,"\t",3)
			if len(a)!=3||!validTime(a[0])||!ValidID(a[1])||!utf8.ValidString(a[2])||seen[a[1]]{return errors.New("invalid or duplicate memo record")}
			seen[a[1]]=true
			m:=Memo{ID:a[1],Time:a[0],Body:a[2],Original:a[2],History:history[a[1]]}
			for _,event:=range m.History{switch event.Action{case "E":m.Body=event.Body;case "D":m.Deleted=true;case "R":m.Deleted=false}}
			month=append(month,m);return nil
		});if e!=nil{return e}
		for i:=len(month)-1;i>=0;i--{if !visit(month[i]){return nil}}
	}
	// Orphaned edit records indicate a damaged or incomplete migration.
	for id:=range history{if !seen[id]{return errors.New("edit record refers to missing memo")}}
	return nil
}
func match(text string,words []string)bool{
	text=strings.ToLower(text)
	for _,w:=range words{if !strings.Contains(text,strings.ToLower(w)){return false}}
	return true
}
func DisplayTime(s string)string{
	if len(s)>=16{return s[:10]+" "+s[11:16]};return s
}
func DisplayInline(s string)string{
	if len(s)>=19{return strings.ReplaceAll(s[:10],"-","/")+" "+s[11:19]};return s
}
func Matches(m *Memo,q Query)bool{
	if m.Deleted&&!q.Deleted{return false}
	words:=strings.FieldsFunc(q.Text,func(r rune)bool{return unicode.IsSpace(r)||r==','})
	current:=len(words)==0||!m.Deleted&&match(m.Body+" "+m.ID+" "+m.Time+" "+DisplayInline(m.Time),words)
	historical:=false
	if !current&&q.History&&len(words)>0{
		historical=match(m.Original,words)
		for _,ev:=range m.History{if ev.Action=="E"&&match(ev.Body,words){historical=true;break}}
	}
	m.HistoricalMatch=historical
	return current||historical
}
func (s *Store) Search(q Query)([]Memo,bool,error){
	if q.Offset<0||q.Limit<1||q.Limit>500||len(q.Text)>4096{return nil,false,ErrInvalid}
	unlock,e:=files.Lock(s.lock,false);if e!=nil{return nil,false,e};defer unlock()
	result:=make([]Memo,0,q.Limit)
	offset:=q.Offset
	more:=false
	e=s.walk(func(m Memo)bool{
		if !Matches(&m,q){return true}
		if offset>0{offset--;return true}
		if len(result)>=q.Limit{more=true;return false}
		result=append(result,m);return true
	})
	return result,more,e
}
func (s *Store) Find(id string)(Memo,error){
	if !ValidID(id){return Memo{},ErrInvalid}
	unlock,e:=files.Lock(s.lock,false);if e!=nil{return Memo{},e};defer unlock()
	return s.find(id)
}
func (s *Store) find(id string)(Memo,error){
	var found Memo
	e:=s.walk(func(m Memo)bool{if m.ID==id{found=m;return false};return true})
	if e!=nil{return Memo{},e}
	if found.ID==""{return Memo{},ErrNotFound}
	return found,nil
}
func (s *Store) Add(body string)(Memo,error){
	body=Normal(body);if !validBody(body){return Memo{},ErrInvalid}
	unlock,e:=files.Lock(s.lock,true);if e!=nil{return Memo{},e};defer unlock()
	id,e:=files.RandomHex(8);if e!=nil{return Memo{},e}
	stamp:=s.stamp()
	path:=filepath.Join(s.data,stamp[:7]+".txt")
	e=files.Append(path,[]byte(stamp+"\t"+id+"\t"+body+"\n"))
	if e!=nil{return Memo{},e}
	return Memo{ID:id,Time:stamp,Body:body,Original:body},nil
}
func(s *Store) Change(id,action,body string) error{
	if !ValidID(id)||(action!="E"&&action!="D"&&action!="R"){return ErrInvalid}
	if action=="E"{body=Normal(body);if !validBody(body){return ErrInvalid}}else{body=""}
	unlock,e:=files.Lock(s.lock,true);if e!=nil{return e};defer unlock()
	m,e:=s.find(id);if e!=nil{return e}
	if m.Deleted!=(action=="R"){return ErrState}
	return files.Append(s.edits,[]byte(s.stamp()+"\t"+id+"\t"+action+"\t"+body+"\n"))
}

// Verify reads a complete immutable snapshot and detects malformed records.
func(s *Store) Verify()(int,error){
	unlock,e:=files.Lock(s.lock,false);if e!=nil{return 0,e};defer unlock()
	n:=0;e=s.walk(func(Memo)bool{n++;return true});return n,e
}

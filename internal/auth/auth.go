// Package auth implements browser sessions and independent MCP credentials.
// The browser auth.conf, sessions and Shortcut digest are compatible with v0.1.1.
package auth

import (
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"time"
	"unicode/utf8"

	"oneline/internal/files"
)
const Lifetime=90*24*time.Hour
const rounds=600000
var ErrDenied=errors.New("authentication denied")
var ErrRate=errors.New("too many login attempts")
type Manager struct {dir string; lifetime time.Duration; now func()time.Time}
type credential struct {username,algorithm,salt,hash,id string; iterations int}
type attempt struct {Until int64; Count int}
func validUsername(s string)bool{return strings.TrimSpace(s)==s && s!=""&&len(s)<=128&&utf8.ValidString(s)&&!strings.ContainsAny(s,"\x00\r\n\t=")}
func validPassword(s string)bool{return len(s)>0&&len(s)<=1024&&utf8.ValidString(s)&&!strings.ContainsAny(s,"\x00\r\n")}
func Open(dir string,lifetime time.Duration)(*Manager,error){
	m:=&Manager{dir,lifetime,time.Now}
	if e:=files.PrivateDir(dir);e!=nil{return nil,e}
	if e:=files.PrivateDir(filepath.Join(dir,"sessions"));e!=nil{return nil,e}
	if _,e:=m.credential();e!=nil{return nil,e}
	return m,nil
}
func (m *Manager) credential()(credential,error){
	var c credential
	v,e:=files.ReadKV(filepath.Join(m.dir,"auth.conf"));if e!=nil{return c,e}
	c=credential{v["username"],v["algorithm"],v["salt"],v["password_hash"],v["auth_id"],0}
	c.iterations,e=strconv.Atoi(v["iterations"])
	if e!=nil||c.iterations<100000||c.iterations>2000000||!validUsername(c.username)||!files.Hex(c.hash,32)||!(files.Hex(c.id,16)||files.Hex(c.id,32))||!(files.Hex(c.salt,16)||files.Hex(c.salt,32))||(c.algorithm!="pbkdf2-hmac-sha1"&&c.algorithm!="pbkdf2-hmac-sha256"){return c,errors.New("invalid credentials")}
	return c,nil
}
func SetLogin(dir,user,password string)error{
	if !validUsername(user)||!validPassword(password)||utf8.RuneCountInString(password)<15{return errors.New("login name and password of at least 15 characters required")}
	if e:=files.EnsureDir(dir);e!=nil{return e}
	if e:=files.EnsureDir(filepath.Join(dir,"sessions"));e!=nil{return e}
	unlock,e:=files.Lock(filepath.Join(dir,".auth.lock"),true);if e!=nil{return e};defer unlock()
	salt,e:=files.RandomHex(32);if e!=nil{return e}
	id,e:=files.RandomHex(32);if e!=nil{return e}
	decoded,_:=hex.DecodeString(salt)
	hash:=hex.EncodeToString(files.PBKDF2(sha256.New,password,decoded,rounds))
	data:=fmt.Sprintf("username=%s\nalgorithm=pbkdf2-hmac-sha256\niterations=%d\nsalt=%s\npassword_hash=%s\nauth_id=%s\n",user,rounds,salt,hash,id)
	if e=files.AtomicWrite(filepath.Join(dir,"auth.conf"),[]byte(data));e!=nil{return e}
	if e=os.Remove(filepath.Join(dir,"attempts.json"));e!=nil&&!os.IsNotExist(e){return e}
	return nil
}
func (m *Manager) Login(user,password string)(string,time.Time,error){
	unlock,e:=files.Lock(filepath.Join(m.dir,".auth.lock"),true);if e!=nil{return "",time.Time{},e};defer unlock()
	zero:=time.Time{}
	now:=m.now()
	ap:=filepath.Join(m.dir,"attempts.json")
	var a attempt
	b,e:=files.Read(ap,4096)
	if e==nil{if json.Unmarshal(b,&a)!=nil||a.Count<0||a.Count>5{return "",zero,errors.New("invalid attempt record")}}else if !os.IsNotExist(e){return "",zero,e}
	if a.Until<=now.Unix(){a=attempt{Until:now.Add(time.Minute).Unix()}}
	if a.Count>=5{return "",zero,ErrRate}
	a.Count++
	b,_=json.Marshal(a);if e=files.AtomicWrite(ap,b);e!=nil{return "",zero,e}
	if !validPassword(password)||!validUsername(user){return "",zero,ErrDenied}
	c,e:=m.credential();if e!=nil{return "",zero,e}
	salt,_:=hex.DecodeString(c.salt)
	h:=sha256.New
	if c.algorithm=="pbkdf2-hmac-sha1"{h=sha1.New}
	d:=hex.EncodeToString(files.PBKDF2(h,password,salt,c.iterations))
	if !files.Equal(d,c.hash)||!files.Equal(user,c.username){return "",zero,ErrDenied}
	token,e:=files.RandomHex(32);if e!=nil{return "",zero,e}
	exp:=now.Add(m.lifetime)
	if e=files.AtomicWrite(m.sessionPath(token),[]byte(fmt.Sprintf("%d\n%s\n",exp.Unix(),c.id)));e!=nil{return "",zero,e}
	// Clean only expired private session records after a successful login.
	entries,_:=os.ReadDir(filepath.Join(m.dir,"sessions"))
	for _,entry:=range entries{
		n:=entry.Name()
		if !strings.HasSuffix(n,".session")||!files.Hex(strings.TrimSuffix(n,".session"),32){continue}
		p:=filepath.Join(m.dir,"sessions",n)
		b,e:=files.Read(p,512);if e!=nil{continue}
		v,_,_:=strings.Cut(string(b),"\n")
		if expires,e:=strconv.ParseInt(v,10,64);e==nil&&expires<=now.Unix(){_=os.Remove(p)}
	}
	_=os.Remove(ap)
	return token,exp,nil
}
func (m *Manager) sessionPath(token string)string{return filepath.Join(m.dir,"sessions",files.Digest(token)+".session")}
func (m *Manager) Validate(token string)(bool,error){
	if !files.Hex(token,32){return false,nil}
	b,e:=files.Read(m.sessionPath(token),512)
	if os.IsNotExist(e){return false,nil};if e!=nil{return false,e}
	lines:=strings.Split(strings.TrimSuffix(string(b),"\n"),"\n")
	if len(lines)!=2{return false,errors.New("invalid session")}
	exp,e:=strconv.ParseInt(lines[0],10,64);if e!=nil{return false,e}
	c,e:=m.credential();if e!=nil{return false,e}
	return exp>m.now().Unix()&&files.Equal(lines[1],c.id),nil
}
func(m *Manager) Logout(token string)error{
	if !files.Hex(token,32){return nil}
	e:=os.Remove(m.sessionPath(token));if os.IsNotExist(e){return nil};return e
}
func ShortcutValid(dir,token string)(bool,error){
	if !files.Hex(token,32){return false,nil}
	v,e:=files.ReadKV(filepath.Join(dir,"shortcut.conf"));if e!=nil{return false,e}
	if v["algorithm"]!="sha256"||!files.Hex(v["token_hash"],32){return false,errors.New("invalid Shortcut token configuration")}
	return files.Equal(files.Digest(token),v["token_hash"]),nil
}
func NewShortcut(dir string)(string,error){
	if e:=files.PrivateDir(dir);e!=nil{return "",e}
	token,e:=files.RandomHex(32);if e!=nil{return "",e}
	e=files.AtomicWrite(filepath.Join(dir,"shortcut.conf"),[]byte("algorithm=sha256\ntoken_hash="+files.Digest(token)+"\ncreated_at="+time.Now().Format(time.RFC3339)+"\n"))
	if e!=nil{return "",e};return token,nil
}
func SecureHeaders(w http.ResponseWriter){
	w.Header().Set("Cache-Control","no-store")
	w.Header().Set("Referrer-Policy","same-origin")
	w.Header().Set("X-Content-Type-Options","nosniff")
	w.Header().Set("X-Frame-Options","DENY")
}

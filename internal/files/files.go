// Package files contains private-file and cross-process locking primitives.
package files

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"errors"
	"fmt"
	"hash"
	"io"
	"os"
	"path/filepath"
	"strings"
	"syscall"
)

func PrivateDir(path string) error {
	st, err := os.Lstat(path)
	if err != nil { return err }
	if !st.IsDir() || st.Mode().Perm()&0077 != 0 { return errors.New("private directory required (0700)") }
	return nil
}
func EnsureDir(path string) error {
	if err := os.Mkdir(path, 0700); err != nil && !os.IsExist(err) { return err }
	return PrivateDir(path)
}
func OpenPrivate(path string, flags int) (*os.File, error) {
	f, err := os.OpenFile(path, flags|syscall.O_NOFOLLOW|syscall.O_NONBLOCK, 0600)
	if err != nil { return nil, err }
	st, err := f.Stat()
	if err != nil || !st.Mode().IsRegular() || st.Mode().Perm()&0077 != 0 {
		f.Close()
		return nil, errors.New("private regular file required (0600)")
	}
	return f, nil
}
func Read(path string, limit int64) ([]byte, error) {
	f, err := OpenPrivate(path, os.O_RDONLY)
	if err != nil { return nil, err }
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if err != nil { return nil, err }
	if int64(len(b)) > limit { return nil, errors.New("file too large") }
	return b, nil
}
func ReadKV(path string) (map[string]string,error) {
	b, err := Read(path, 8192)
	if err != nil { return nil, err }
	m := map[string]string{}
	for _, l := range strings.Split(string(b), "\n") {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l,"#") { continue }
		k,v,ok := strings.Cut(l,"=")
		k,v = strings.TrimSpace(k),strings.TrimSpace(v)
		if !ok || k=="" { return nil,errors.New("invalid key-value file") }
		if _,exists:=m[k]; exists { return nil,errors.New("duplicate key") }
		m[k]=v
	}
	return m,nil
}
func AtomicWrite(path string, data []byte) error {
	f, err := os.CreateTemp(filepath.Dir(path), ".oneline-")
	if err != nil { return err }
	defer os.Remove(f.Name())
	defer f.Close()
	if _,err=f.Write(data); err!=nil { return err }
	if err=f.Sync(); err!=nil { return err }
	if err=f.Close(); err!=nil { return err }
	if err=os.Rename(f.Name(),path); err!=nil { return err }
	d,err:=os.Open(filepath.Dir(path))
	if err!=nil { return err }
	defer d.Close()
	return d.Sync()
}
func Lock(path string, exclusive bool) (func(),error) {
	f,err:=OpenPrivate(path,os.O_RDWR|os.O_CREATE)
	if err!=nil { return nil,err }
	mode:=syscall.LOCK_SH
	if exclusive { mode=syscall.LOCK_EX }
	if err=syscall.Flock(int(f.Fd()),mode); err!=nil { f.Close();return nil,err }
	return func(){ _=syscall.Flock(int(f.Fd()),syscall.LOCK_UN);_=f.Close() },nil
}
func Append(path string, b []byte) error {
	f,err:=OpenPrivate(path,os.O_CREATE|os.O_APPEND|os.O_RDWR)
	if err!=nil { return err }
	defer f.Close()
	st,e:=f.Stat();if e!=nil{return e}
	if st.Size()>0 {var tail [1]byte; if _,e=f.ReadAt(tail[:],st.Size()-1);e!=nil{return e};if tail[0]!='\n'{return errors.New("unterminated record; repair before appending")}}
	if n,e:=f.Write(b); e!=nil { return e } else if n!=len(b) { return io.ErrShortWrite }
	return f.Sync()
}
func RandomHex(n int) (string,error) {
	b:=make([]byte,n)
	if _,err:=rand.Read(b);err!=nil{return "",err}
	return hex.EncodeToString(b),nil
}
func Hex(s string,n int) bool {
	if len(s)!=2*n { return false }
	b,e:=hex.DecodeString(s)
	return e==nil && hex.EncodeToString(b)==s
}
func Digest(s string) string { b:=sha256.Sum256([]byte(s));return hex.EncodeToString(b[:]) }
func Equal(a,b string) bool { return subtle.ConstantTimeCompare([]byte(a),[]byte(b))==1 }

// PBKDF2 as specified by RFC 8018; needed for legacy Ruby PBKDF2-SHA1 and
// Go 1.23 (the last toolchain supporting Linux kernel 2.6.32).
// This is deliberately restricted to a 32-byte derived key.
func PBKDF2(h func() hash.Hash,password string,salt []byte,iterations int) []byte {
	mac:=hmac.New(h,[]byte(password))
	size:=mac.Size()
	out:=make([]byte,0,32+size)
	for block:=1;len(out)<32;block++ {
		mac.Reset()
		mac.Write(salt)
		mac.Write([]byte{0,0,0,byte(block)})
		u:=mac.Sum(nil)
		t:=append([]byte(nil),u...)
		for i:=1;i<iterations;i++ {
			mac.Reset()
			mac.Write(u)
			u=mac.Sum(u[:0])
			for j:=range t { t[j]^=u[j] }
		}
		out=append(out,t...)
	}
	return out[:32]
}
func ReadPassword(r io.Reader) (string,error) {
	b,e:=io.ReadAll(io.LimitReader(r,4097))
	if e!=nil {return "",e}
	if len(b)>4096 {return "",errors.New("password input too long")}
	lines:=strings.Split(strings.TrimSuffix(string(b),"\n"),"\n")
	if len(lines)!=2 || strings.TrimSuffix(lines[0],"\r")!=strings.TrimSuffix(lines[1],"\r") {return "",fmt.Errorf("two matching password lines required")}
	return strings.TrimSuffix(lines[0],"\r"),nil
}

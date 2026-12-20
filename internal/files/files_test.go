package files

import(
	"crypto/sha1"
	"crypto/sha256"
	"encoding/hex"
	"hash"
	"os"
	"path/filepath"
	"testing"
)
func TestPBKDF2(t *testing.T){
	cases:=[]struct{h func()hash.Hash;want string}{
		{sha1.New,"4b007901b765489abead49d926f721d065a429c12e463f6c4cd79401085b03db"},
		{sha256.New,"c5e478d59288c841aa530db6845c4c8d962893a001ce4e11a4963873aa98134a"},
	}
	for _,c:=range cases{
		if got:=hex.EncodeToString(PBKDF2(c.h,"password",[]byte("salt"),4096));got!=c.want{t.Fatalf("PBKDF2 mismatch: %s",got)}
	}
}
func TestPrivateFiles(t *testing.T){
	d:=t.TempDir();p:=filepath.Join(d,"memo")
	if e:=os.WriteFile(p,[]byte("first\n"),0600);e!=nil{t.Fatal(e)}
	if e:=Append(p,[]byte("second\n"));e!=nil{t.Fatal(e)}
	b,e:=Read(p,100);if e!=nil||string(b)!="first\nsecond\n"{t.Fatalf("%q %v",b,e)}
	if e=os.Chmod(p,0644);e!=nil{t.Fatal(e)};if _,e=Read(p,100);e==nil{t.Fatal("world-readable file accepted")}
	link:=filepath.Join(d,"link");if e=os.Symlink(p,link);e!=nil{t.Fatal(e)};if _,e=Read(link,100);e==nil{t.Fatal("symlink accepted")}
	if e=os.WriteFile(filepath.Join(d,"bad"),[]byte("broken"),0600);e!=nil{t.Fatal(e)}
	if e=Append(filepath.Join(d,"bad"),[]byte("second\n"));e==nil{t.Fatal("append after incomplete line")}
}

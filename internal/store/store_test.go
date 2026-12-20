package store

import(
	"os"
	"path/filepath"
	"sync"
	"testing"
	"time"
)
func fixture(t *testing.T)*Store{
	t.Helper()
	d:=t.TempDir();if e:=os.Chmod(d,0700);e!=nil{t.Fatal(e)}
	for _,n:=range []string{"data","edits","private"}{if e:=os.Mkdir(filepath.Join(d,n),0700);e!=nil{t.Fatal(e)}}
	s,e:=Open(d);if e!=nil{t.Fatal(e)}
	s.now=func()time.Time{return time.Date(2026,12,20,8,0,0,0,time.UTC)}
	p:=filepath.Join(d,"data","2026-11.txt")
	b:="2026-11-01T01:42:15+09:00\ta7c31d9e842fb610\t元のメモ alpha\n"
	if e=os.WriteFile(p,[]byte(b),0600);e!=nil{t.Fatal(e)}
	return s
}
func TestLegacyLifecycle(t *testing.T){
	s:=fixture(t)
	id:="a7c31d9e842fb610"
	m,e:=s.Find(id);if e!=nil||m.Body!="元のメモ alpha" {t.Fatalf("%+v %v",m,e)}
	add,e:=s.Add("新しい\r\nメモ\tβ");if e!=nil||add.Body!="新しい メモ β"||add.Time!="2026-12-20T17:00:00+09:00"{t.Fatalf("%+v %v",add,e)}
	if e=s.Change(id,"E","changed gamma");e!=nil{t.Fatal(e)}
	ms,more,e:=s.Search(Query{Text:"alpha",History:true,Limit:10});if e!=nil||more||len(ms)!=1||!ms[0].HistoricalMatch{t.Fatalf("%+v %v",ms,e)}
	if e=s.Change(id,"D","");e!=nil{t.Fatal(e)}
	ms,_,e=s.Search(Query{Text:"gamma",Limit:10});if e!=nil||len(ms)!=0{t.Fatalf("%+v %v",ms,e)}
	if e=s.Change(id,"E","forbidden");e!=ErrState{t.Fatal("editing deleted memo was permitted")}
	if e=s.Change(id,"R","");e!=nil{t.Fatal(e)}
	m,e=s.Find(id);if e!=nil||m.Deleted||m.Body!="changed gamma"||len(m.History)!=3{t.Fatalf("%+v %v",m,e)}
	ms,more,e=s.Search(Query{Limit:1});if e!=nil||!more||len(ms)!=1||ms[0].ID!=add.ID{t.Fatalf("%+v %v",ms,e)}
	ms,more,e=s.Search(Query{Limit:1,Offset:1});if e!=nil||more||len(ms)!=1||ms[0].ID!=id{t.Fatalf("%+v %v",ms,e)}
	ms,_,e=s.Search(Query{Text:"2026/12/20 17:00 β",Limit:20});if e!=nil||len(ms)!=1{t.Fatalf("%+v %v",ms,e)}
	b,e:=os.ReadFile(filepath.Join(s.data,"2026-11.txt"));if e!=nil||string(b)!="2026-11-01T01:42:15+09:00\ta7c31d9e842fb610\t元のメモ alpha\n"{t.Fatal("original data changed")}
}
func TestConcurrentAppend(t *testing.T){
	s:=fixture(t);var wg sync.WaitGroup
	for i:=0;i<20;i++{wg.Add(1);go func(){defer wg.Done();if _,e:=s.Add("concurrent");e!=nil{t.Error(e)}}()}
	wg.Wait();n,e:=s.Verify();if e!=nil||n!=21{t.Fatalf("%d %v",n,e)}
}

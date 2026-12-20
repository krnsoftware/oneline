package web

import (
	"bytes"
	_ "embed"
	"errors"
	"html"
	"html/template"
	"net/http"
	"net/url"
	"path/filepath"
	"regexp"
	"strconv"
	"strings"
	"time"

	"oneline/internal/auth"
	"oneline/internal/config"
	"oneline/internal/files"
	"oneline/internal/store"
)

//go:embed page.html
var pageSource string
var linkPattern=regexp.MustCompile(`https?://[^\s<>"']+`)
func linkify(s string) template.HTML {
	var b strings.Builder; pos:=0
	for _,loc:=range linkPattern.FindAllStringIndex(s,-1){
		b.WriteString(html.EscapeString(s[pos:loc[0]]))
		target:=html.EscapeString(s[loc[0]:loc[1]])
		b.WriteString(`<a href="`+target+`" target="_blank" rel="noopener noreferrer" referrerpolicy="no-referrer">`+target+`</a>`)
		pos=loc[1]
	}
	b.WriteString(html.EscapeString(s[pos:]))
	return template.HTML(b.String())
}
func bit(b bool)string{if b{return "1"};return "0"}
var page=template.Must(template.New("page").Funcs(template.FuncMap{"bit":bit,"linkify":linkify,"display":store.DisplayTime,"inline":store.DisplayInline}).Parse(pageSource))
type version struct{Time,Body,Label,Action string;Current bool}
type fragment struct{Memo store.Memo; Query store.Query; CSRF string; Versions []version}
func newFragment(m store.Memo,q store.Query,csrf string)fragment{
	f:=fragment{Memo:m,Query:q,CSRF:csrf}
	if len(m.History)==0{return f}
	cur:=m.Original
	v:=[]version{{Time:m.Time,Body:cur,Label:"作成",Action:"C"}}
	for _,e:=range m.History{
		x:=version{Time:e.Time,Action:e.Action}
		switch e.Action{case "E":cur=e.Body;x.Body=cur;x.Label="修正"
		case "D":x.Label="削除"
		case "R":x.Body=cur;x.Label="復活"}
		v=append(v,x)
	}
	for i:=len(v)-1;i>=0;i--{x:=v[i];if i==len(v)-1{x.Current=true;if x.Action!="D"&&x.Action!="R"{x.Label="現在"}};f.Versions=append(f.Versions,x)}
	return f
}
type view struct{Query store.Query; CSRF,Added,Undo string; More,SearchActive bool;Memos []fragment}
type Handler struct{cfg config.Config;store *store.Store;auth *auth.Manager}
func New(c config.Config,s *store.Store,a *auth.Manager)*Handler{return &Handler{c,s,a}}
func render(w http.ResponseWriter,status int,name string,data any){
	var b bytes.Buffer
	if e:=page.ExecuteTemplate(&b,name,data);e!=nil{http.Error(w,"render failed",500);return}
	w.Header().Set("Content-Type","text/html; charset=utf-8")
	w.WriteHeader(status);_,_=w.Write(b.Bytes())
}
func sameOrigin(c config.Config,r *http.Request)bool{
	if len(r.Header.Values("Origin"))>0{return c.SameOrigin(r)}
	u,e:=url.Parse(r.Referer());return e==nil&&u.Scheme=="https"&&u.Host==c.URL.Host
}
func session(r *http.Request)string{
	token:=""
	for _,c:=range r.Cookies(){if c.Name=="oneline_session"{if token!=""{return ""};token=c.Value}}
	return token
}
func csrf(token string)string{return files.Digest("oneline csrf v1:"+token)}
func(h *Handler) setCookie(w http.ResponseWriter,token string,expires time.Time,maxAge int){
	path:=filepath.Dir(h.cfg.URL.Path);if path!="/"{path+="/"}
	http.SetCookie(w,&http.Cookie{Name:"oneline_session",Value:token,Path:path,Expires:expires,MaxAge:maxAge,Secure:true,HttpOnly:true,SameSite:http.SameSiteLaxMode})
}
func query(v url.Values)store.Query{
	offset,_:=strconv.Atoi(v.Get("offset"));if offset<0{offset=0}
	return store.Query{Text:store.Normal(v.Get("q")),History:v.Get("history")=="1",Deleted:v.Get("show_deleted")=="1"||v.Get("deleted_only")=="1",Offset:offset,Limit:store.PageSize}
}
func(h *Handler) redirect(w http.ResponseWriter,r *http.Request,values url.Values,id string){
	location:=h.cfg.URL.Path
	if len(values)>0{location+="?"+values.Encode()}
	if store.ValidID(id){location+="#m-"+id}
	http.Redirect(w,r,location,http.StatusSeeOther)
}
func fragmentReply(w http.ResponseWriter,status int,more bool,fragments []fragment){
	var b bytes.Buffer
	for _,f:=range fragments{if e:=page.ExecuteTemplate(&b,"memo",f);e!=nil{http.Error(w,"render failed",500);return}}
	w.Header().Set("X-Oneline-Count",strconv.Itoa(len(fragments)))
	w.Header().Set("X-Oneline-Has-More",bit(more))
	w.Header().Set("Content-Type","text/html; charset=utf-8")
	w.WriteHeader(status);_,_=w.Write(b.Bytes())
}
func (h *Handler) ServeHTTP(w http.ResponseWriter,r *http.Request){
	auth.SecureHeaders(w)
	w.Header().Set("Content-Security-Policy","default-src 'self'; script-src 'self'; style-src 'self'; object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'")
	// DirectoryIndex access is redirected to the configured canonical URL.
	dir:=filepath.Dir(h.cfg.URL.Path);if dir!="/"{dir+="/"}
	if r.Method=="GET"&&h.cfg.CheckRequest(r,dir){
		location:=h.cfg.URL.Path;if r.URL.RawQuery!=""{location+="?"+r.URL.RawQuery};http.Redirect(w,r,location,303);return
	}
	if !h.cfg.CheckRequest(r,h.cfg.URL.Path){http.Error(w,"invalid HTTPS request",403);return}
	if r.Method!="GET"&&r.Method!="POST"{w.Header().Set("Allow","GET, POST");http.Error(w,"method not allowed",405);return}
	if r.Method=="POST"{
		if !sameOrigin(h.cfg,r){http.Error(w,"invalid origin",403);return}
		r.Body=http.MaxBytesReader(w,r.Body,65536)
		if e:=r.ParseForm();e!=nil{http.Error(w,"invalid form",400);return}
		for _,v:=range r.PostForm{if len(v)!=1{http.Error(w,"duplicate form field",400);return}}
		if r.PostForm.Get("action")=="login"{
			token,exp,e:=h.auth.Login(store.Normal(r.PostForm.Get("username")),r.PostForm.Get("password"))
			if errors.Is(e,auth.ErrDenied){render(w,401,"login","name または password が違います。");return}
			if errors.Is(e,auth.ErrRate){w.Header().Set("Retry-After","60");render(w,429,"login","ログイン試行回数が多すぎます。");return}
			if e!=nil{http.Error(w,"login unavailable",503);return}
			h.setCookie(w,token,exp,int(auth.Lifetime.Seconds()));h.redirect(w,r,nil,"");return
		}
	}
	token:=session(r);valid,e:=h.auth.Validate(token)
	if e!=nil{http.Error(w,"authentication unavailable",503);return}
	if !valid{
		if r.URL.Query().Get("partial")=="1"||(r.PostForm.Get("action")=="add_ajax"||r.PostForm.Get("action")=="edit_ajax"){http.Error(w,"login required",401);return}
		render(w,200,"login","");return
	}
	cs:=csrf(token)
	if r.Method=="POST"{
		p:=r.PostForm
		if !files.Equal(p.Get("csrf"),cs){http.Error(w,"invalid CSRF token",403);return}
		switch p.Get("action"){
		case "logout":
			if e=h.auth.Logout(token);e!=nil{http.Error(w,"logout failed",503);return}
			h.setCookie(w,"",time.Unix(0,0),-1);h.redirect(w,r,nil,"")
		case "add","add_ajax":
			body:=store.Normal(p.Get("memo"))
			if len(body)>store.MaxMemoBytes{http.Error(w,"memo too large",413);return}
			m,e:=h.store.Add(body);if e!=nil{if errors.Is(e,store.ErrInvalid){http.Error(w,"empty or invalid memo",422)}else{http.Error(w,"save failed",500)};return}
			if p.Get("action")=="add"{h.redirect(w,r,url.Values{"added":{m.ID}},m.ID);return}
			q:=query(p);q.Offset=0
			// Match the added memo against the active filter without changing the
			// list's offset if the new memo doesn't belong in it.
			f:=[]fragment{}
			if store.Matches(&m,q){f=append(f,newFragment(m,q,cs))}
			fragmentReply(w,201,false,f)
		case "edit","edit_ajax","delete","restore":
			action:=map[string]string{"edit":"E","edit_ajax":"E","delete":"D","restore":"R"}[p.Get("action")]
			id:=p.Get("id")
			if e:=h.store.Change(id,action,p.Get("memo"));e!=nil{
				if errors.Is(e,store.ErrInvalid){http.Error(w,"invalid memo",422)}else if errors.Is(e,store.ErrNotFound)||errors.Is(e,store.ErrState){http.Error(w,"memo changed or not found",409)}else{http.Error(w,"save failed",500)};return
			}
			if p.Get("action")=="edit_ajax"{
				q:=store.Query{Text:store.Normal(p.Get("return_q")),History:p.Get("return_history")=="1",Deleted:p.Get("return_show_deleted")=="1"}
				m,e:=h.store.Find(id);if e!=nil{http.Error(w,"saved; reload to refresh",500);return}
				f:=[]fragment{}
				if store.Matches(&m,q){f=append(f,newFragment(m,q,cs))}
				fragmentReply(w,200,false,f);return
			}
			v:=url.Values{}
			if x:=p.Get("return_q");x!=""{v.Set("q",x)}
			if p.Get("return_history")=="1"{v.Set("history","1")}
			if p.Get("return_show_deleted")=="1"{v.Set("show_deleted","1")}
			if action=="D"{v.Set("deleted",id);id=""}
			h.redirect(w,r,v,id)
		default:http.Error(w,"unknown action",400)
		}
		return
	}
	v:=r.URL.Query();q:=query(v)
	if v.Get("partial")!="1"{q.Offset=0}
	memos,more,e:=h.store.Search(q);if e!=nil{if errors.Is(e,store.ErrInvalid){http.Error(w,"invalid search",400)}else{http.Error(w,"data unavailable",500)};return}
	fragments:=make([]fragment,0,len(memos));for _,m:=range memos{fragments=append(fragments,newFragment(m,q,cs))}
	if v.Get("partial")=="1"{fragmentReply(w,200,more,fragments);return}
	data:=view{Query:q,CSRF:cs,More:more,SearchActive:v.Get("find")=="1"||q.Text!=""||q.History||q.Deleted,Memos:fragments}
	if store.ValidID(v.Get("added")){data.Added=v.Get("added")}
	if store.ValidID(v.Get("deleted")){if m,e:=h.store.Find(v.Get("deleted"));e==nil&&m.Deleted{data.Undo=m.ID}}
	render(w,200,"main",data)
}

// Package shortcut provides the existing write-only Shortcuts endpoint.
package shortcut

import (
	"fmt"
	"io"
	"mime"
	"net/http"

	"oneline/internal/auth"
	"oneline/internal/config"
	"oneline/internal/store"
)

func Handler(c config.Config,s *store.Store) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
		auth.SecureHeaders(w)
		w.Header().Set("Referrer-Policy","no-referrer")
		if !c.CheckRequest(r,c.PostPath())||!c.SameOrigin(r){http.Error(w,"invalid HTTPS request",403);return}
		if r.Method!="POST"{w.Header().Set("Allow","POST");http.Error(w,"POST only",405);return}
		if r.URL.RawQuery!=""{http.Error(w,"unexpected query",400);return}
		a:=r.Header.Values("X-Oneline-Token")
		if len(a)!=1{http.Error(w,"forbidden",403);return}
		ok,e:=auth.ShortcutValid(c.Private(),a[0])
		if e!=nil{http.Error(w,"shortcut token is not configured",503);return}
		if !ok{http.Error(w,"forbidden",403);return}
		if r.ContentLength>32768{http.Error(w,"request too large",413);return}
		r.Body=http.MaxBytesReader(w,r.Body,32768)
		m,_,e:=mime.ParseMediaType(r.Header.Get("Content-Type"))
		if e!=nil{http.Error(w,"invalid form",415);return}
		var memo string
		if m=="multipart/form-data"{
			// Streaming multipart parser: only one short text field, no temp uploads.
			reader,e:=r.MultipartReader();if e!=nil{http.Error(w,"invalid form",400);return}
			part,e:=reader.NextPart();if e!=nil||part.FormName()!="memo"||part.FileName()!=""{http.Error(w,"invalid form",400);return}
			buf,e:=io.ReadAll(io.LimitReader(part,store.MaxMemoBytes+1))
			if e!=nil||len(buf)>store.MaxMemoBytes{http.Error(w,"invalid or too large memo",413);return}
			memo=string(buf);if _,e=reader.NextPart();e!=io.EOF{http.Error(w,"unexpected form field",400);return}
		}else if m=="application/x-www-form-urlencoded"{
			if e=r.ParseForm();e!=nil||len(r.PostForm)!=1||len(r.PostForm["memo"])!=1{http.Error(w,"invalid form",400);return}
			memo=r.PostForm.Get("memo")
		}else{http.Error(w,"form required",415);return}
		if len(store.Normal(memo))>store.MaxMemoBytes{http.Error(w,"memo is too large",413);return}
		item,e:=s.Add(memo)
		if e==store.ErrInvalid{http.Error(w,"memo is empty or invalid",400);return}
		if e!=nil{http.Error(w,"save failed",500);return}
		w.Header().Set("Content-Type","text/plain; charset=utf-8")
		w.WriteHeader(201);fmt.Fprintf(w,"OK\t%s\t%s\n",item.ID,item.Time)
	})
}

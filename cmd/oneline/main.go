package main

import (
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	"oneline/internal/auth"
	"oneline/internal/config"
	"oneline/internal/entry"
	"oneline/internal/files"
	"oneline/internal/store"
	"oneline/internal/web"
)
func main(){
	if os.Getenv("GATEWAY_INTERFACE")!=""{
		entry.Serve(func(c config.Config)(http.Handler,error){
			s,e:=store.Open(c.Root);if e!=nil{return nil,e}
			a,e:=auth.Open(c.Private(),auth.Lifetime);if e!=nil{return nil,e}
			return web.New(c,s,a),nil
		})
		return
	}
	path:=flag.String("config","","absolute path to private oneline.json")
	initDir:=flag.Bool("init",false,"create data, edits and private directories")
	login:=flag.String("set-login","","set browser login name; password twice on stdin")
	token:=flag.Bool("new-shortcut-token",false,"generate or rotate append-only Shortcut token")
	check:=flag.Bool("check-data",false,"verify all memo and edit records without modifying them")
	flag.Parse()
	n:=0;for _,v:=range []bool{*initDir,*login!="",*token,*check}{if v{n++}}
	if n!=1||flag.NArg()!=0{log.Fatal("select exactly one administration operation")}
	c,e:=config.Load(*path);if e!=nil{log.Fatal(e)}
	switch{
	case *initDir:
		e=c.Init()
	case *login!="":
		var password string
		password,e=files.ReadPassword(os.Stdin);if e==nil{e=auth.SetLogin(c.Private(),*login,password)}
		if e==nil{fmt.Println("Browser login set; previous sessions revoked.")}
	case *token:
		var v string;v,e=auth.NewShortcut(c.Private());if e==nil{fmt.Println(v)}
	case *check:
		var s *store.Store;s,e=store.Open(c.Root)
		if e==nil{var n int;n,e=s.Verify();if e==nil{fmt.Printf("%d memo records verified\n",n)}}
	}
	if e!=nil{log.Fatal(e)}
}

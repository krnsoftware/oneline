package main

import (
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"flag"
	"fmt"
	"log"
	"net/http"
	"os"

	"oneline/internal/config"
	"oneline/internal/entry"
	"oneline/internal/files"
	"oneline/internal/mcpoauth"
)
func main(){
	if os.Getenv("GATEWAY_INTERFACE")!=""{
		entry.Serve(func(base config.Config)(http.Handler,error){
			c,e:=mcpoauth.Load(base);if e!=nil{return nil,e}
			return mcpoauth.New(c)
		})
		return
	}
	path:=flag.String("config","","absolute path to private oneline.json")
	secret:=flag.Bool("new-client-secret",false,"generate OAuth client secret and SHA256 hash")
	pass:=flag.Bool("set-passphrase",false,"set separate AI passphrase from two matching stdin lines")
	metadata:=flag.String("metadata","","print authorization or resource metadata")
	flag.Parse()
	n:=0;for _,v:=range []bool{*secret,*pass,*metadata!=""}{if v{n++}}
	if n!=1||flag.NArg()!=0{log.Fatal("select exactly one administration operation")}
	if *secret{
		b:=make([]byte,32);if _,e:=rand.Read(b);e!=nil{log.Fatal(e)}
		s:=base64.RawURLEncoding.EncodeToString(b)
		fmt.Printf("client_secret: %s\nclient_secret_sha256: %s\n",s,files.Digest(s));return
	}
	base,e:=config.Load(*path);if e!=nil{log.Fatal(e)}
	c,e:=mcpoauth.Load(base);if e!=nil{log.Fatal(e)}
	if *metadata!=""{v,e:=c.Metadata(*metadata);if e!=nil{log.Fatal(e)};enc:=json.NewEncoder(os.Stdout);enc.SetIndent("","  ");if e=enc.Encode(v);e!=nil{log.Fatal(e)};return}
	password,e:=files.ReadPassword(os.Stdin);if e!=nil{log.Fatal(e)}
	if e=mcpoauth.SetPassphrase(c,password);e!=nil{log.Fatal(e)}
	fmt.Println("AI passphrase set; previous MCP grants revoked.")
}

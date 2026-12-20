package main

import (
	"net/http"

	"oneline/internal/config"
	"oneline/internal/entry"
	"oneline/internal/shortcut"
	"oneline/internal/store"
)
func main(){
	entry.Serve(func(c config.Config)(http.Handler,error){
		s,e:=store.Open(c.Root);if e!=nil{return nil,e}
		return shortcut.Handler(c,s),nil
	})
}

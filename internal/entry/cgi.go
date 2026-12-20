package entry

import (
	"log"
	"net/http"
	"net/http/cgi"

	"oneline/internal/auth"
	"oneline/internal/config"
)

// Serve loads only the webserver-controlled config and never returns private
// paths or raw filesystem/config errors to a client.
func Serve(factory func(config.Config)(http.Handler,error)){
	c,e:=config.LoadCGI()
	var h http.Handler
	if e==nil{h,e=factory(c)}
	if e!=nil{
		log.Print("oneline CGI configuration unavailable")
		h=http.HandlerFunc(func(w http.ResponseWriter,r *http.Request){
			auth.SecureHeaders(w);http.Error(w,"oneline unavailable",503)
		})
	}
	if e=cgi.Serve(h);e!=nil{log.Print("oneline CGI request failed")}
}

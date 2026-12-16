//go:build with_utls

package tls

import (
 "context"
 "crypto/ecdh"
 "crypto/rand"
 stdtls "crypto/tls"
 "encoding/base64"
 "io"
 "net"
 "testing"
 "time"

 "github.com/sagernet/sing-box/option"
 "github.com/sagernet/sing/common/logger"
)

func TestRealityLoopbackDec16(t *testing.T) {
 ctx := context.Background()
 key,err:=ecdh.X25519().GenerateKey(rand.Reader); if err!=nil { t.Fatal(err) }
 cert,err:=GenerateKeyPair(nil,nil,time.Now,"example.com"); if err!=nil {t.Fatal(err)}
 backend,err:=stdtls.Listen("tcp","127.0.0.1:0",&stdtls.Config{Certificates:[]stdtls.Certificate{*cert},MinVersion:stdtls.VersionTLS13}); if err!=nil {t.Fatal(err)}; defer backend.Close()
 go func(){ for { c,e:=backend.Accept(); if e!=nil{return}; go func(){ defer c.Close(); c.SetDeadline(time.Now().Add(8*time.Second)); _,_=io.Copy(io.Discard,c) }() } }()
 port:=backend.Addr().(*net.TCPAddr).Port
 serverOpt:=option.InboundTLSOptions{Enabled:true,ServerName:"example.com",Reality:&option.InboundRealityOptions{Enabled:true,Handshake:option.InboundRealityHandshakeOptions{ServerOptions:option.ServerOptions{Server:"127.0.0.1",ServerPort:uint16(port)}},PrivateKey:base64.RawURLEncoding.EncodeToString(key.Bytes()),ShortID:[]string{"0123456789abcdef"}}}
 server,err:=NewRealityServer(ctx,logger.NOP(),serverOpt); if err!=nil {t.Fatal(err)}
 clientOpt:=option.OutboundTLSOptions{Enabled:true,ServerName:"example.com",UTLS:&option.OutboundUTLSOptions{Enabled:true},Reality:&option.OutboundRealityOptions{Enabled:true,PublicKey:base64.RawURLEncoding.EncodeToString(key.PublicKey().Bytes()),ShortID:"0123456789abcdef"}}
 client,err:=NewRealityClient(ctx,logger.NOP(),"127.0.0.1",clientOpt); if err!=nil {t.Fatal(err)}
 ln,err:=net.Listen("tcp","127.0.0.1:0"); if err!=nil {t.Fatal(err)}; defer ln.Close()
 srv:=make(chan error,1)
 go func(){raw,e:=ln.Accept(); if e!=nil {srv<-e;return}; defer raw.Close(); raw.SetDeadline(time.Now().Add(8*time.Second)); c,e:=server.Server(raw); if e!=nil {srv<-e;return}; b:=make([]byte,4); if _,e=io.ReadFull(c,b); e!=nil {srv<-e;return}; if string(b)!="ping" {srv<-io.ErrUnexpectedEOF;return}; _,e=c.Write([]byte("pong")); srv<-e}()
 raw,err:=net.DialTimeout("tcp",ln.Addr().String(),3*time.Second); if err!=nil {t.Fatal(err)}; defer raw.Close(); raw.SetDeadline(time.Now().Add(8*time.Second))
 c,err:=client.Client(raw); if err!=nil {t.Fatalf("REALITY client handshake: %v",err)}
 if _,err=c.Write([]byte("ping"));err!=nil {t.Fatal(err)}; b:=make([]byte,4); if _,err=io.ReadFull(c,b);err!=nil {t.Fatal(err)}; if string(b)!="pong" {t.Fatalf("unexpected reply %q",b)}
 if err=<-srv;err!=nil {t.Fatalf("REALITY server: %v",err)}
}

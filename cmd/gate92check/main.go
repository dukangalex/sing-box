package main
import("io";"os";"encoding/base64";"github.com/sagernet/sing-box/experimental/libbox")
func main(){ b,e:=io.ReadAll(io.LimitReader(os.Stdin,1048576)); if e!=nil {os.Exit(2)}; err:=libbox.CheckConfig(string(b)); if err==nil {println("OK");return}; os.Stdout.WriteString("ERR:"+base64.StdEncoding.EncodeToString([]byte(err.Error()))+"\n") }

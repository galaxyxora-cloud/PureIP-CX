using System;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;

namespace PureIP {
 internal static class LocalProxy {
  internal static string UriFor(LocalRoute v){return UriFor(v.Kind,v.Port,v.IPv6);}
  internal static string UriFor(string kind,int port,bool ipv6=false){
   Util.Require(port>0&&port<=65535&&(kind=="http"||kind=="socks5"),"需要本机 HTTP 或 SOCKS5 代理。");
   return (kind=="http"?"http":"socks5h")+(ipv6?"://[::1]:":"://127.0.0.1:")+port;
  }
  internal static LocalRoute Parse(string value){
   var m=Regex.Match(value??"",@"\A(http|socks5h?)://(127\.0\.0\.1|localhost|\[::1\]):([0-9]{1,5})/?\z",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
   Util.Require(m.Success,"请输入本机代理，例如 http://127.0.0.1:10809 或 socks5h://127.0.0.1:10808。");
   var v=new LocalRoute{Kind=Util.Same(m.Groups[1].Value,"http")?"http":"socks5",IPv6=m.Groups[2].Value=="[::1]",Port=Int32.Parse(m.Groups[3].Value)};
   UriFor(v);
   if(Util.Same(m.Groups[2].Value,"localhost")&&!Catalog.TcpListeners().Any(x=>x.Local&&x.Port==v.Port))
    v.IPv6=Catalog.TcpListeners(true).Any(x=>x.Local&&x.Port==v.Port);
   return v;
  }
  static void Write(Stream stream,byte[] data){stream.Write(data,0,data.Length);}
  static byte[] Read(Stream stream,int n){
   var bytes=new byte[n];int pos=0;
   while(pos<n){int read=stream.Read(bytes,pos,n-pos);if(read<=0)throw new IOException();pos+=read;}
   return bytes;
  }
  internal static TcpClient Open(int port,int pid,int timeout=1800,bool ipv6=false){
   Util.Require(pid>4&&Catalog.ListenerPid(port,false,ipv6)==pid,"监听进程已变化，请刷新后重试。");
   var client=new TcpClient(ipv6?AddressFamily.InterNetworkV6:AddressFamily.InterNetwork);
   try{
    client.SendTimeout=timeout;client.ReceiveTimeout=timeout;
    var ar=client.BeginConnect(ipv6?IPAddress.IPv6Loopback:IPAddress.Loopback,port,null,null);
    using(var h=ar.AsyncWaitHandle){if(!h.WaitOne(1500))throw new TimeoutException();}
    client.EndConnect(ar);
    Util.Require(Catalog.ListenerPid(port,false,ipv6)==pid,"监听进程已变化，请刷新后重试。");
    return client;
   }catch{client.Close();throw;}
  }
  static void Hello(Stream stream){
   Write(stream,new byte[]{5,1,0});
   var response=Read(stream,2);
   Util.Require(response[0]==5,"未收到 SOCKS5 握手回应。");
   Util.Require(response[1]==0,"该 SOCKS5 端口不支持免认证连接。请选择免认证的本机入口。");
  }
  static void ConnectHttp(Stream stream,string target){
   Write(stream,Encoding.ASCII.GetBytes("CONNECT "+target+" HTTP/1.1\r\nHost: "+target+"\r\n\r\n"));
   var header=new StringBuilder();
   while(header.Length<8192){
    int b=stream.ReadByte();if(b<0)throw new IOException();
    header.Append((char)b);int n=header.Length;
    if(n>=4&&header[n-4]=='\r'&&header[n-3]=='\n'&&header[n-2]=='\r'&&header[n-1]=='\n'){
     string start=header.ToString();
     Util.Require(!Regex.IsMatch(start,@"\AHTTP/1\.[01] 407\b"),"该 HTTP 代理要求认证。请选择免认证的本机入口。");
     Util.Require(Regex.IsMatch(start,@"\AHTTP/1\.[01] 200[ \r]"),"该端口未接受 HTTP CONNECT 隧道。");
     return;
    }
   }
   throw new IOException();
  }
  internal static void Tunnel(Stream stream,string kind,string host,int port){
   IPAddress ip;bool literal=IPAddress.TryParse(host,out ip);
   Util.Require(port>0&&port<=65535&&(literal&&Util.Same(ip.ToString(),host)&&!host.Contains("%")||
    !literal&&Regex.IsMatch(host,@"\A[a-zA-Z0-9.\-]{1,253}\z")),"无效的连接地址。");
   if(kind=="http"){ConnectHttp(stream,(host.Contains(":")?"["+host+"]":host)+":"+port);return;}
   Util.Require(kind=="socks5","不支持的代理协议。");
   Hello(stream);
   var name=literal?ip.GetAddressBytes():Encoding.ASCII.GetBytes(host);
   var start=literal?new byte[]{5,1,0,(byte)(name.Length==4?1:4)}:new byte[]{5,1,0,3,(byte)name.Length};
   Write(stream,start.Concat(name).Concat(new[]{(byte)(port>>8),(byte)port}).ToArray());
   var prefix=Read(stream,4);
   Util.Require(prefix[0]==5&&prefix[1]==0&&prefix[2]==0,"SOCKS5 代理未能建立检测连接。");
   int len=prefix[3]==1?4:prefix[3]==4?16:prefix[3]==3?Read(stream,1)[0]:0;
   Util.Require(len>0,"SOCKS5 代理返回了无效地址。");Read(stream,len+2);
  }
  static void CheckHttp(NetworkStream connection){
   // A web or management server can return 200 to OPTIONS or even CONNECT.
   // Require a unique challenge to reach a temporary loopback-only listener.
   var callback=new TcpListener(IPAddress.Loopback,0);
   try{
    callback.ExclusiveAddressUse=true;callback.Start(1);
    int port=((IPEndPoint)callback.LocalEndpoint).Port;
    ConnectHttp(connection,"127.0.0.1:"+port);
    var nonce=Guid.NewGuid().ToByteArray();
    Write(connection,nonce);
    if(!callback.Server.Poll(1300000,SelectMode.SelectRead))throw new IOException();
    using(var peer=callback.AcceptTcpClient()){
     peer.ReceiveTimeout=1200;
     Util.Require(Read(peer.GetStream(),nonce.Length).SequenceEqual(nonce),"HTTP 隧道验证未通过。");
    }
   }finally{callback.Stop();}
  }
  internal static void Check(LocalRoute v,int pid){
   try{
    using(var tcp=Open(v.Port,pid,1800,v.IPv6))
    using(var abort=new Timer(_=>{try{tcp.Close();}catch{}},null,3800,Timeout.Infinite)){
     if(v.Kind=="socks5")Hello(tcp.GetStream());
     else if(v.Kind=="http")CheckHttp(tcp.GetStream());
     else throw new InvalidOperationException("不支持的本机代理协议。");
    }
    Util.Require(Catalog.ListenerPid(v.Port,false,v.IPv6)==pid,"验证期间进程已变化。");
   }catch(InvalidOperationException){throw;}
   catch{throw new InvalidOperationException(v.Kind=="socks5"?"未收到有效的 SOCKS5 握手。":"HTTP 回环验证未通过。请确认端口支持 CONNECT 且允许访问本机。");}
  }
  internal static LocalRoute Identify(VpnSource source,Engine engine,string requested){
   if(source.IsAdapter){
    var adapter=source.Create("direct");Catalog.VerifyLocal(adapter,engine);return adapter;
   }
   Util.Require(requested==""||requested=="http"||requested=="socks5","无效的代理协议。");
   var kinds=requested!=""?new[]{requested}:source.Hint=="socks5"?new[]{"socks5","http"}:new[]{"http","socks5"};
   string error="";
   foreach(string kind in kinds){
    var route=source.Create(kind);
    var live=Catalog.VerifyLocal(route,engine);
    Util.Require(live.Pid==source.Pid,"客户端已重启，请刷新后再选择。");
    try{Check(route,live.Pid);return route;}
    catch(InvalidOperationException e){if(requested!=""||e.Message.Contains("要求认证")||e.Message.Contains("不支持免认证"))throw;error=e.Message;}
   }
   throw new InvalidOperationException("无法验证这个端口。请选择允许本机回环的 HTTP 代理或免认证 SOCKS5 入口。"+error);
  }
 }
}

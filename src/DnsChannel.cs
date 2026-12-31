using System;
using System.IO;
using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Security.Authentication;
using System.Linq;
using System.Collections.Generic;
using System.Globalization;
using Map=System.Collections.Generic.Dictionary<string,object>;

namespace PureIP {
 // All connections below accept a literal IP. There is no operating-system
 // name resolution, automatic proxy selection, redirect or alternate network.
 internal sealed class VerifiedPath:IDisposable {
  internal readonly LocalRoute Route;
  internal readonly VpnSource Source;
  internal readonly bool V6;
  readonly object gate=new object();
  readonly Engine engine;
  readonly string expected;
  readonly Control isolated;
  readonly string auth,proxy;
  int generation;
  volatile bool stopped;
  internal bool Revoked{get{return stopped;}}
  volatile TcpClient connection;
  SslStream tls;
  internal Reading Witness{get;private set;}
  internal const string Resolver="cloudflare-dns.com";
  internal static readonly IPAddress Dns4=IPAddress.Parse("1.1.1.1"),Dns6=IPAddress.Parse("2606:4700:4700::1111");
  internal static string Key(LocalRoute v){return v.Kind+"|"+v.Address()+"|"+v.Binding;}
  internal VerifiedPath(LocalRoute route,Engine owner=null,string pinned=""){
   Route=Util.Clone(route);engine=owner??new Engine();expected=pinned;
   Source=Catalog.VerifyLocal(Route,engine);
   V6=Source.IsAdapter&&Source.IPv6;
   if(!Source.IsAdapter)LocalProxy.Check(Route,Source.Pid);
  }
  internal VerifiedPath(int port,string token,Control controller,string target){
   isolated=controller;auth=token;proxy=target;expected="";
   Route=new LocalRoute{Kind="http",Port=port};
   Source=new VpnSource{Port=port,Pid=controller.ServerPid};
   Check();
  }
  internal void CheckChain(TcpClient socket){
   if(isolated!=null)ExitTest.Match(isolated,((IPEndPoint)socket.Client.LocalEndPoint).Port,proxy);
  }
  internal void Check(){
   Util.Require(!stopped,"此会话已停止。");
   try{
    if(isolated!=null){
     Util.Require(Source.Pid>4&&Catalog.ListenerPid(Route.Port,true)==Source.Pid,"临时检测端口归属有变化，已停止检测。");
     return;
    }
    var current=Catalog.VerifyLocal(Route,engine);
    Util.Require(current.Binding==Source.Binding&&current.Pid==Source.Pid&&current.Index==Source.Index&&
     Object.Equals(current.Address,Source.Address),"出口进程、地址或网卡已改变，已停止转发。请重新启动。");
   }catch{stopped=true;throw;}
  }
  internal static TcpClient DialAdapter(VpnSource nic,IPAddress ip,int port){
   var tcp=new TcpClient(ip.AddressFamily);
   try{
    ExitTest.BindInterface(tcp,nic);
    var pending=tcp.BeginConnect(ip,port,null,null);
    using(var handle=pending.AsyncWaitHandle){if(!handle.WaitOne(8500))throw new TimeoutException();}
    tcp.EndConnect(pending);
    Util.Require(nic.Address.Equals(((IPEndPoint)tcp.Client.LocalEndPoint).Address),"连接未绑定所选网卡。");
    return tcp;
   }catch{tcp.Close();throw;}
  }
  TcpClient Open(IPAddress ip,int port){
   Check();
   var tcp=Source.IsAdapter?DialAdapter(Source,ip,port):LocalProxy.Open(Route.Port,Source.Pid,8500,Route.IPv6);
   try{
    tcp.SendTimeout=tcp.ReceiveTimeout=8500;tcp.NoDelay=true;
    if(isolated!=null){
     Util.Require(port==443,"临时检测仅支持 HTTPS。");
     ExitTest.Connect(tcp.GetStream(),ip.AddressFamily==AddressFamily.InterNetworkV6?"["+ip+"]":ip.ToString(),auth);
    }else if(!Source.IsAdapter)LocalProxy.Tunnel(tcp.GetStream(),Route.Kind,ip.ToString(),port);
    Check();return tcp;
   }catch{tcp.Close();throw;}
  }
  void Disconnect(){
   if(connection!=null)try{connection.Close();}catch{}
   if(tls!=null)try{tls.Dispose();}catch{}
   connection=null;tls=null;
  }
  void Connect(){
   Check();
   connection=Open(V6?Dns6:Dns4,443);
#if ROUTE_FIXTURE
   tls=new SslStream(connection.GetStream(),false,RouteFixture.VerifyCertificate);
#else
   tls=new SslStream(connection.GetStream(),false);
#endif
   tls.ReadTimeout=tls.WriteTimeout=8500;
   using(var abort=Deadline(connection))tls.AuthenticateAsClient(Resolver,null,SslProtocols.Tls12,false);
   CheckChain(connection);
   // This public trace and subsequent DNS requests share the same TLS channel.
   // A reconnect must pass the same check again before a new name is sent.
   var observed=Reading.Parse(Request("/cdn-cgi/trace","text/plain"));
   if(expected!=""&&!Util.Same(expected,observed.Ip)){
    stopped=true;throw new InvalidOperationException("公网出口与已锁定的 IP 不符，已停止。请确认 VPN 节点。");
   }
   if(Witness!=null&&!Util.Same(Witness.Ip,observed.Ip)){
    stopped=true;throw new InvalidOperationException("检测到公网出口变化，此会话已停止。请确认线路后重新启动。");
   }
   var control=Query("one.one.one.one",V6);
   var primary=V6?Dns6:Dns4;
   var secondary=IPAddress.Parse(V6?"2606:4700:4700::1001":"1.0.0.1");
   Util.Require(control.Contains(primary)&&control.All(ip=>ip.Equals(primary)||ip.Equals(secondary)),"外部 DNS 验证未通过，未放行应用。");
   Check();Witness=observed;Interlocked.Increment(ref generation);
  }
  static Timer Deadline(TcpClient active){
   return new Timer(_=>{try{active.Close();}catch{}},null,14000,Timeout.Infinite);
  }
  string Request(string path,string accept){
   byte[] request=Encoding.ASCII.GetBytes("GET "+path+" HTTP/1.1\r\nHost: "+Resolver+"\r\nAccept: "+accept+
    "\r\nAccept-Encoding: identity\r\nCache-Control: no-cache\r\nConnection: keep-alive\r\nUser-Agent: PureIP-CX/"+ProductVersion.Value+"\r\n\r\n");
   using(var abort=Deadline(connection)){
    tls.Write(request,0,request.Length);
    return DnsHttp.Response(tls,accept);
   }
  }
  IPAddress[] Query(string host,bool v6){
   string text=Request("/dns-query?name="+Uri.EscapeDataString(host)+"&type="+(v6?"AAAA":"A"),"application/dns-json");
   return Answers(text,host,v6);
  }
  internal static IPAddress[] Answers(string text,string host,bool v6){
   const string invalid="加密 DNS 返回的内容不完整或与请求不一致。";
   Map data;try{data=Util.Read<Map>(text);}catch{throw new InvalidOperationException(invalid);}
   int type=v6?28:1;
   var question=data.A("Question").OfType<Map>().ToArray();
   Util.Require(data!=null&&data.ContainsKey("Status")&&Object.Equals(data["Status"],0)&&data.ContainsKey("TC")&&Object.Equals(data["TC"],false)&&
    question.Length==1&&question[0].N("type")==type&&Util.Same(question[0].S("name").TrimEnd('.'),host),invalid);
   var entries=data.A("Answer").OfType<Map>().ToArray();
   Util.Require(entries.Length<=128,invalid);
   var result=new List<IPAddress>();var seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   for(int n=0;n<16;n++){
    Util.Require(seen.Add(host),invalid);
    var rows=entries.Where(x=>Util.Same(x.S("name").TrimEnd('.'),host)).ToArray();
    var alias=rows.Where(x=>x.N("type")==5).ToArray();
    if(alias.Length>0){
     Util.Require(alias.Length==1&&!rows.Any(x=>x.N("type")==type),invalid);
     host=Util.Domain(alias[0].S("data"));continue;
    }
    foreach(var row in rows.Where(x=>x.N("type")==type)){
     var ip=IPAddress.Parse(Reading.From(row.S("data"),"").Ip);
     Util.Require((ip.AddressFamily==AddressFamily.InterNetworkV6)==v6,invalid);
     result.Add(ip);
    }
    break;
   }
   return result.Distinct().ToArray();
  }
  internal void Prove(){Resolve(null);}
  internal IPAddress Resolve(string host,bool fresh=false){
   // A previously opened TLS connection can survive a VPN node switch.
   // New relay connections require a new probe. Concurrent requests may
   // share only a proof that finished after the requests arrived.
   int previous=Volatile.Read(ref generation);
   lock(gate){
    if(fresh&&generation==previous)Disconnect();
    for(int attempt=0;attempt<2;attempt++){
     bool reused=tls!=null;
     try{
      Check();
      if(tls==null)Connect();
      if(host==null)return null;
      IPAddress literal;
      if(IPAddress.TryParse(host,out literal)){
       Util.Require(!Source.IsAdapter||V6==(literal.AddressFamily==AddressFamily.InterNetworkV6),"网卡不支持该地址类型。");
       return IPAddress.Parse(Reading.From(literal.ToString(),"").Ip);
      }
      host=Util.Domain(host);
      var ips=Query(host,V6);
      if(ips.Length==0&&!Source.IsAdapter)ips=Query(host,true);
      Util.Require(ips.Length>0,"域名没有可用的公网地址。");
      Check();return ips[0];
     }catch(IOException){
      Disconnect();if(!reused||attempt!=0)break;
     }catch(InvalidOperationException){Disconnect();throw;}
     catch{Disconnect();break;}
    }
    throw new InvalidOperationException("无法通过所选出口完成 Cloudflare 加密 DNS 检查。未使用系统 DNS，也未切换其他线路。");
   }
  }
  internal TcpClient Dial(string host,int port,bool fresh=false){
   var ip=Resolve(host,fresh);
   Util.Require(Witness!=null&&!stopped&&port>0&&port<=65535,"外部检查尚未通过。");
   return Open(ip,port);
  }
  public void Dispose(){
   stopped=true;var pending=connection;
   if(pending!=null)try{pending.Close();}catch{}
   lock(gate){Disconnect();}
  }
 }
}

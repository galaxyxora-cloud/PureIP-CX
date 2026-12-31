using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using Map=System.Collections.Generic.Dictionary<string,object>;
namespace PureIP {
 internal static class ExitTest {
  // No persistent test listener or change to the primary controller. We only
  // pass the selected standalone outbound to the temporary core in memory.
  static string Unquote(string text){
   string t=text.Trim();
   if(t.StartsWith("\""))return Util.Read<string>(t);
   if(t.StartsWith("'")&&t.EndsWith("'"))return t.Substring(1,t.Length-2).Replace("''","'");
   return t;
  }
  public static string Selected(string yaml,string name){
   var match=Regex.Match(yaml,@"(?m)^proxies: *\r?\n");
   Util.Require(match.Success&&Engine.Usable(name),"此线路没有可用的独立节点。");
   string items=yaml.Substring(match.Index+match.Length);
   string first=items.StartsWith("  - ")?"  ":"";
   int end=Regex.Match(items,@"(?m)^[a-zA-Z0-9_-]+:").Index;
   if(end>0)items=items.Substring(0,end);
   var blocks=Regex.Split(items,"(?m)(?=^"+first+"- )");
   foreach(string raw in blocks){
    if(raw.Trim()=="")continue;
    string b=raw.EndsWith("\n")?raw:raw+"\n";
    if(first.Length!=0)b=Regex.Replace(b,@"(?m)^  ","");
    if(b.StartsWith("- {")){
     Map obj;try{obj=Util.Read<Map>(b.Substring(2));}catch{continue;}
     if(obj.S("name")!=name)continue;
     Util.Require(!obj.ContainsKey("dialer-proxy")&&!obj.ContainsKey("interface-name")&&obj.S("type")!="direct","暂不支持独立检测链式或绑定网卡的订阅节点。");
    }else{
     var k=Regex.Match(b,@"(?m)^(?:- |  )name: +([^\r\n]+)");
     if(!k.Success||Unquote(k.Groups[1].Value)!=name)continue;
     Util.Require(!Regex.IsMatch(b,@"(?m)^(?:- |  )(?:dialer-proxy|interface-name|routing-mark|<<):|^(?:- |  )type:\s*(direct|reject|dns)\s*$"),"不支持独立检测特殊出站，请在连接检查中核对。");
    }
    Util.Require(b.StartsWith("- ")&&!Regex.IsMatch(b,@"(?m)^(?!- |  |\r?$).+"),"不支持的节点格式。");
    return b;
   }
   throw new InvalidOperationException("当前节点没有独立的本机配置，可能来自动态提供器。已取消检测。");
  }
  static string Core(){
   foreach(var p in Process.GetProcessesByName("clash-verge"))using(p){
    string path=Catalog.ProcessPath(p.Id);if(path=="")continue;
    string candidate=Path.Combine(Path.GetDirectoryName(path),"verge-mihomo.exe");
    if(File.Exists(candidate))return candidate;
   }
   throw new InvalidOperationException("请先打开 Clash Verge。");
  }
  static string Header(Stream s){
   var t=new StringBuilder();
   while(t.Length<12288){
    int c=s.ReadByte();if(c<0)throw new IOException();t.Append((char)c);
    int n=t.Length;if(n>=4&&t[n-4]=='\r'&&t[n-3]=='\n'&&t[n-2]=='\r'&&t[n-1]=='\n')return t.ToString();
   }
   throw new IOException();
  }
  internal static string Body(Stream s,string header){
   // Chunk lengths count bytes, not UTF-16 characters. Decode UTF-8 only
   // after dechunking so split Chinese labels survive transport.
   const int limit=65536;
   using(var ms=new MemoryStream()){
    var buf=new byte[4096];int n;
    while((n=s.Read(buf,0,buf.Length))>0){ms.Write(buf,0,n);if(ms.Length>limit)throw new IOException();}
    var bytes=ms.ToArray();
    if(!Regex.IsMatch(header,@"(?im)^transfer-encoding:\s*chunked\s*$")){
     var length=Regex.Match(header,@"(?im)^content-length:\s*([0-9]+)\s*$");
     int count;
     if(length.Success&&(!Int32.TryParse(length.Groups[1].Value,out count)||count!=bytes.Length))throw new IOException();
     return Util.U8.GetString(bytes);
    }
    using(var decoded=new MemoryStream()){
     int pos=0;
     while(pos<bytes.Length){
      int end=Array.IndexOf<byte>(bytes,13,pos),len;
      if(end<pos||end-pos>128||end+1>=bytes.Length||bytes[end+1]!=10||
       !Int32.TryParse(Encoding.ASCII.GetString(bytes,pos,end-pos).Split(';')[0],System.Globalization.NumberStyles.HexNumber,System.Globalization.CultureInfo.InvariantCulture,out len)||len<0)throw new IOException();
      pos=end+2;
      if(len>bytes.Length-pos-2)throw new IOException();
      if(len==0)return Util.U8.GetString(decoded.ToArray());
      if(bytes[pos+len]!=13||bytes[pos+len+1]!=10)throw new IOException();
      decoded.Write(bytes,pos,len);pos+=len+2;
     }
     throw new IOException();
    }
   }
  }
  internal static void Connect(Stream net,string host,string auth){
   string user=Convert.ToBase64String(Encoding.ASCII.GetBytes(auth));
   byte[] hello=Encoding.ASCII.GetBytes("CONNECT "+host+":443 HTTP/1.1\r\nHost: "+host+":443\r\nProxy-Authorization: Basic "+user+"\r\n\r\n");
   net.Write(hello,0,hello.Length);Util.Require(Header(net).StartsWith("HTTP/1.1 200 "),"检测端口未建立通道。");
  }
  internal static void Match(Control test,int source,string expected){
   bool hit=test.Call("/connections").A("connections").OfType<Map>().Any(x=>x.M("metadata").N("sourcePort")==source&&x.A("chains").OfType<string>().FirstOrDefault()==expected);
   Util.Require(hit,"无法确认请求确实经过指定线路，已丢弃结果。");
  }
  internal static Reading Fetch(Stream tls,bool quality){
   string path=quality?"/api/v1/ip?locale=zh":"/cdn-cgi/trace";
   byte[] request=Encoding.ASCII.GetBytes("GET "+path+" HTTP/1.1\r\nHost: "+Host(quality)+"\r\nCache-Control: no-cache\r\nConnection: close\r\nAccept-Encoding: identity\r\nUser-Agent: CX-PureIP/"+ProductVersion.Value+"\r\n\r\n");
   tls.Write(request,0,request.Length);
   var header=Header(tls);
   Util.Require(!header.StartsWith("HTTP/1.1 429 "),"检测服务已限流，请稍后再试。不会自动重试。");
   Util.Require(header.StartsWith("HTTP/1.1 200 "),quality?"纯净度接口暂不可用，请稍后重试或仅查询 IP。":"Cloudflare 检测服务无有效响应。");
   string body=Body(tls,header);
   return quality?Quality.Parse(body):Reading.Parse(body);
  }
  static string Host(bool quality){return quality?"ipnet.coffee":"www.cloudflare.com";}
  internal static void BindInterface(TcpClient tcp,VpnSource nic){
   Util.Require(nic.Index>0&&nic.Address!=null&&nic.Address.AddressFamily==tcp.Client.AddressFamily,"无法确认网卡的地址与接口。");
   // Windows expects the IPv4 index in network byte order and IPv6 in host byte order.
   bool ipv6=nic.Address.AddressFamily==AddressFamily.InterNetworkV6;
   tcp.Client.SetSocketOption(ipv6?SocketOptionLevel.IPv6:SocketOptionLevel.IP,(SocketOptionName)31,ipv6?nic.Index:IPAddress.HostToNetworkOrder(nic.Index));
   tcp.Client.Bind(new IPEndPoint(nic.Address,0));
  }
  static IPAddress ResolveHost(string host,AddressFamily family){
   var pending=Dns.BeginGetHostAddresses(host,null,null);
   using(var wait=pending.AsyncWaitHandle){if(!wait.WaitOne(6000))throw new TimeoutException();}
   foreach(var ip in Dns.EndGetHostAddresses(pending).Where(a=>a.AddressFamily==family)){
    try{Reading.From(ip.ToString(),"");return ip;}catch(InvalidOperationException){}
   }
   throw new InvalidOperationException("系统 DNS 未返回与网卡匹配的公网地址。请检查 IPv4 / IPv6 和 Fake-IP 设置。");
  }
  // The standalone path never opens a Clash profile, starts a core, changes
  // routing policy, or retries through a different network on failure.
  internal static Reading VerifyLocal(Engine engine,LocalRoute local,bool quality){
   var source=Catalog.VerifyLocal(local,engine);
   string host=Host(quality);
   if(!source.IsAdapter)LocalProxy.Check(local,source.Pid);
   var ip=source.IsAdapter?ResolveHost(host,source.Address.AddressFamily):null;
   using(var tcp=source.IsAdapter?new TcpClient(ip.AddressFamily):LocalProxy.Open(local.Port,source.Pid,10000,local.IPv6))
   using(var abort=new Timer(_=>{try{tcp.Close();}catch{}},null,16500,Timeout.Infinite)){
    tcp.ReceiveTimeout=10000;tcp.SendTimeout=5000;
    if(source.IsAdapter){BindInterface(tcp,source);tcp.Connect(ip,443);}
    using(var stream=tcp.GetStream()){
     if(!source.IsAdapter)LocalProxy.Tunnel(stream,local.Kind,host,443);
     using(var tls=new SslStream(stream,false)){
      tls.AuthenticateAsClient(host,null,SslProtocols.Tls12,false);
      var result=Fetch(tls,quality);
      var after=Catalog.VerifyLocal(local,engine);
      Util.Require(after.Binding==source.Binding&&after.Pid==source.Pid&&after.Index==source.Index&&
       (!source.IsAdapter||source.Address.Equals(after.Address)&&source.Address.Equals(((IPEndPoint)tcp.Client.LocalEndPoint).Address)),
       "检测期间本机出口变化，结果已丢弃。");
      return result;
     }
    }
   }
  }
  static Reading Trace(int port,string auth,Control test,string expected,bool quality){
   string host=Host(quality);
   using(var tcp=new TcpClient(AddressFamily.InterNetwork)){
    tcp.ReceiveTimeout=10000;tcp.SendTimeout=5000;tcp.Connect(IPAddress.Loopback,port);
    using(var abort=new Timer(_=>{try{tcp.Close();}catch{}},null,16500,Timeout.Infinite))
    using(var net=tcp.GetStream()){
     Connect(net,host,auth);
     using(var tls=new SslStream(net,false)){
      tls.AuthenticateAsClient(host,null,SslProtocols.Tls12,false);
      Match(test,((IPEndPoint)tcp.Client.LocalEndPoint).Port,expected);
      return Fetch(tls,quality);
     }
    }
   }
  }
  public static Reading Run(string outbound,string name,string binary,Func<int,string,Control,string,Reading> check){
   int port=0;
   string pipe=@"\\.\pipe\verge-mihomo-production-"+Guid.NewGuid().ToString("N")+Util.Id();
   string auth="cx:"+Guid.NewGuid().ToString("N");
   string common="mode: rule\nbind-address: 127.0.0.1\nallow-lan: false\nlog-level: silent\nexternal-controller-pipe: "+pipe+"\ntun:\n  enable: false\nfind-process-mode: off\nprofile:\n  store-selected: false\n  store-fake-ip: false\n";
   string init=Convert.ToBase64String(Util.U8.GetBytes(common+"rules:\n- MATCH,REJECT\n"));

   string work=Path.Combine(Util.Root,"probe-"+Guid.NewGuid().ToString("N"));
   Process child=null;
   try{
    Directory.CreateDirectory(work);
    child=Process.Start(new ProcessStartInfo(binary,"-d \""+work+"\" -config "+init){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Path.GetDirectoryName(binary)});
    var api=new Control(common);
    bool ready=false;
    for(int i=0;i<5&&!child.HasExited;i++){
     try{api.Call("/version");ready=true;break;}catch(TimeoutException){}
    }
    Util.Require(ready,"临时检测内核未能启动。");
    // Allocate after launch so the child cannot inherit the reserved socket.
    var hold=new TcpListener(IPAddress.Loopback,0);
    try{hold.Start();port=((IPEndPoint)hold.LocalEndpoint).Port;}finally{hold.Stop();}
    string live=common+"mixed-port: "+port+"\nauthentication:\n- "+Layer.Quote(auth)+"\nproxies:\n"+outbound+"rules:\n- "+Layer.Quote("MATCH,"+name)+"\n";
    api.StartIsolated(live,pipe);
    var cfg=api.Call("/configs");
    for(int i=0;i<10&&(cfg.N("mixed-port")!=port||Catalog.ListenerPid(port,true)!=child.Id);i++){Thread.Sleep(110);cfg=api.Call("/configs");}
#if TRACEPROBE
    Console.WriteLine("expected "+port+" actual "+cfg.S("mixed-port")+" matches="+api.Call("/rules").A("rules").OfType<Map>().Any(r=>r.S("proxy")==name)+" existing="+api.Call("/proxies").M("proxies").ContainsKey(name));
#endif
    Util.Require(cfg.N("mixed-port")==port&&!cfg.B("allow-lan")&&!cfg.M("tun").B("enable")&&!child.HasExited&&Catalog.ListenerPid(port,true)==child.Id,"未能隔离检测环境，请检查本机回环端口。");
    return check(port,auth,api,name);
   }finally{
    if(child!=null){
     try{if(!child.HasExited){child.Kill();child.WaitForExit(2500);}}finally{child.Dispose();}
    }
    try{
     if(Directory.Exists(work)&&(File.GetAttributes(work)&FileAttributes.ReparsePoint)==0){
      string cache=Path.Combine(work,"cache.db");if(File.Exists(cache))File.Delete(cache);
      Directory.Delete(work,false);
     }
    }catch{}
   }
  }
  public static Reading Verify(Session current,Plan plan,string key,string expected,bool quality=false){
   current.Profile.Check();
   var yaml=Profile.Text(current.Profile.Config);
   Util.Require(Util.Hash(yaml)==current.ConfigHash,"配置已更新，请刷新后重试。");
   var api=new Control(yaml);var now=api.Inspect(false);
   var resolved=key=="default"?plan.Default:key;
   Func<Engine,string> leaf=e=>e.Resolve(resolved);
   Util.Require(leaf(now)==expected,"节点已变动，请按 F5 更新后重试。");
   string outbound,name;
   if(expected.StartsWith("local:")){
    LocalRoute l=plan.Locals.First(x=>x.Key()==expected);Catalog.Test(l,now,false);outbound="- "+Util.J(l.Definition())+"\n";name=l.Alias();
   }else{
    Util.Require(now.Exits.ContainsKey(expected)&&!now.Exits[expected].IsGroup,"当前没有单一出口。");
    outbound=Selected(yaml,expected);name=expected;
   }
   var result=Run(outbound,name,Core(),(port,auth,test,target)=>Trace(port,auth,test,target,quality));
   current.Profile.Check();
   Util.Require(leaf(api.Inspect(false))==expected&&Util.Hash(Profile.Text(current.Profile.Config))==current.ConfigHash,"检测期间线路已切换，结果已作废。");
   return result;
  }
 }
}

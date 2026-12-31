using System;
using System.IO;
using System.Text;
using System.Linq;
using System.Diagnostics;
using System.Net;
using System.Net.Sockets;
using System.Net.NetworkInformation;
using System.Net.Security;
using System.Threading.Tasks;
using System.Security.Authentication;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
namespace PureIP {
 internal static class TraceProbe {
  static void QualityChecks(){
   string raw=@"{""ip"":""203.0.113.8"",""location"":{""country_code"":""JP""},""network"":{""asn"":""AS64500"",""isp"":""示例网络""},""type"":""datacenter"",""score"":65,""data_complete"":true,""flags"":{""proxy"":false,""vpn"":false,""tor"":false,""datacenter"":true,""mobile"":false},""blacklist"":{""listed"":0,""checked"":6},""factors"":[{""points"":-35,""label"":""机房 / 云服务器""}]}";
   var test=Quality.Parse(raw);
   Util.Require(test.Quality.Score==65&&test.Quality.Flags.Single()=="机房"&&test.Quality.Network.Contains("示例网络")&&!test.Quality.Incomplete,"provider fields");
   Util.Require(test.Quality.Reasons.Single().StartsWith("-35")&&test.Quality.Blacklist=="命中 0 / 6","score factors");
   foreach(string score in new[]{"101","-1","true","null","1.5","\"97\""}){
    var data=Quality.Parse(raw.Replace(":65,",":"+score+","));
    Util.Require(!data.Quality.Score.HasValue&&data.Quality.Incomplete,"unknown score must stay unknown");
   }
   var zero=Quality.Parse(raw.Replace(":65,",":0,"));
   Util.Require(zero.Quality.Score==0&&!zero.Quality.Incomplete,"zero is a valid score");
   var degraded=Quality.Parse(raw.Replace("\"score\":65","\"degraded\":true,\"data_as_of\":\"yesterday\""));
   Util.Require(degraded.Quality.Incomplete&&degraded.Quality.Historical&&degraded.Quality.Blacklist=="未完成"&&degraded.Quality.Score==null,"degraded or historical");
   Util.Require(Quality.Parse(raw.Replace("\"tor\":false","\"tor\":null")).Quality.Incomplete&&Quality.Parse(raw.Replace("complete\":true","complete\":false")).Quality.Incomplete,"partial fields");
   foreach(string sample in new[]{"{}","null","{\"error\":\"quota\"}","<html>","{\"ip\":\"10.0.0.2\"}","{\"ip\":\"::ffff:127.0.0.1\"}","{\"ip\":\"fd00::1\"}","{\"ip\":\"127.1\"}"}){
    bool rejected=false;try{Quality.Parse(sample);}catch(InvalidOperationException){rejected=true;}
    Util.Require(rejected,"invalid provider data");
   }
   byte[] source=Util.U8.GetBytes(raw);
   using(var ms=new MemoryStream()){
    Action<string> put=s=>{var b=Encoding.ASCII.GetBytes(s);ms.Write(b,0,b.Length);};
    int split=Array.FindIndex(source,b=>b>127)+1;
    put(split.ToString("x")+"\r\n");ms.Write(source,0,split);put("\r\n"+(source.Length-split).ToString("x")+";extension=x\r\n");
    ms.Write(source,split,source.Length-split);put("\r\n0\r\n\r\n");ms.Position=0;
    Util.Require(ExitTest.Body(ms,"transfer-encoding: chunked")==raw,"chunked UTF-8 split across characters");
   }
   foreach(string bad in new[]{"-1\r\n","fffffff0\r\n","5\r\nx\r\n","2\r\nok\r\n"}){
    bool rejected=false;try{ExitTest.Body(new MemoryStream(Encoding.UTF8.GetBytes(bad)),"Transfer-Encoding: chunked");}catch(IOException){rejected=true;}
    Util.Require(rejected,"malformed chunk");
   }
   test.At=DateTime.Now.AddMinutes(-11);Util.Require(!test.Fresh(),"discard stale reading");
   Console.WriteLine("PASS IP quality flags, partial data, ages, score range, invalid responses and split UTF-8");
  }
  static string Header(Stream s){
   var line=new StringBuilder();
   while(line.Length<8192){
    int b=s.ReadByte();if(b<0)break;line.Append((char)b);
    if(line.ToString().EndsWith("\r\n\r\n"))return line.ToString();
   }
   throw new IOException();
  }
  static void Write(Stream s,string value){byte[] bytes=Util.U8.GetBytes(value);s.Write(bytes,0,bytes.Length);}
  static void Standalone(TcpListener listener,X509Certificate2 cert){
   int port=((IPEndPoint)listener.LocalEndpoint).Port;
   var lo=NetworkInterface.GetAllNetworkInterfaces().First(n=>n.NetworkInterfaceType==NetworkInterfaceType.Loopback);
   var adapter=new VpnSource{Address=IPAddress.Loopback,Index=lo.GetIPProperties().GetIPv4Properties().Index};
   using(var failed=new TcpClient(AddressFamily.InterNetwork)){
    bool rejected=false;
    try{ExitTest.BindInterface(failed,new VpnSource());}catch(InvalidOperationException){rejected=true;}
    Util.Require(rejected&&!failed.Client.IsBound,"unbound route refused");
   }
   if(Socket.OSSupportsIPv6&&lo.Supports(NetworkInterfaceComponent.IPv6)){
    var v6=new VpnSource{Address=IPAddress.IPv6Loopback,Index=lo.GetIPProperties().GetIPv6Properties().Index};
    var echo=new TcpListener(IPAddress.IPv6Loopback,0);
    try{
     echo.Start();
     using(var client=new TcpClient(AddressFamily.InterNetworkV6)){
      ExitTest.BindInterface(client,v6);client.Connect((IPEndPoint)echo.LocalEndpoint);
      using(var peer=echo.AcceptTcpClient()){
       Util.Require(((IPEndPoint)peer.Client.RemoteEndPoint).Address.Equals(v6.Address),"bound IPv6 address");
      }
     }
     Console.WriteLine("PASS IPv6 Windows interface binding");
    }finally{echo.Stop();}
   }
   foreach(string kind in new[]{"http","socks5","direct"}){
    bool quality=kind!="http";
    var server=Task.Run(()=>{
     using(var c=listener.AcceptTcpClient()){
      c.SendTimeout=c.ReceiveTimeout=6000;var net=c.GetStream();
      if(kind=="http"){
       Util.Require(Header(net).StartsWith("CONNECT probe.invalid:443 "),"standalone HTTP host");
       Write(net,"HTTP/1.1 200 Connection established\r\n\r\n");
      }else if(kind=="socks5"){
       var binary=new BinaryReader(net);
       Util.Require(binary.ReadBytes(3).SequenceEqual(new byte[]{5,1,0}),"SOCKS5 no-auth");
       net.Write(new byte[]{5,0},0,2);
       Util.Require(binary.ReadBytes(4).SequenceEqual(new byte[]{5,1,0,3}),"SOCKS5 remote name");
       Util.Require(Encoding.ASCII.GetString(binary.ReadBytes(binary.ReadByte()))=="probe.invalid"&&binary.ReadByte()==1&&binary.ReadByte()==187,"SOCKS5 target and port");
       net.Write(new byte[]{5,0,0,3,2,111,107,0,1},0,9);
      }
      using(var tls=new SslStream(net,false)){
       tls.AuthenticateAsServer(cert,false,SslProtocols.Tls12,false);
       var request=Header(tls);
       Util.Require(request.StartsWith(quality?"GET /api/v1/ip?locale=zh HTTP/1.1\r\nHost: ipnet.coffee\r\n":"GET /cdn-cgi/trace HTTP/1.1\r\nHost: www.cloudflare.com\r\n")&&!request.Contains("Authorization"),"expected standalone request");
       string content=quality?"{\"ip\":\"203.0.113.74\",\"score\":84}":"ip=203.0.113.74\nloc=JP\n";
       Write(tls,"HTTP/1.1 200 OK\r\nConnection: close\r\nContent-Length: "+content.Length+"\r\n\r\n"+content);
      }
     }
    });
    using(var tcp=kind=="direct"?new TcpClient(AddressFamily.InterNetwork):LocalProxy.Open(port,Process.GetCurrentProcess().Id,6000)){
     tcp.ReceiveTimeout=tcp.SendTimeout=6000;
     if(kind=="direct"){
      ExitTest.BindInterface(tcp,adapter);
      tcp.Connect(IPAddress.Loopback,port);
      Util.Require(((IPEndPoint)tcp.Client.LocalEndPoint).Address.Equals(adapter.Address),"pinned interface");
     }else LocalProxy.Tunnel(tcp.GetStream(),kind,"probe.invalid",443);
     using(var tls=new SslStream(tcp.GetStream(),false,(s,remote,chain,errors)=>remote!=null&&remote.GetRawCertData().SequenceEqual(cert.RawData))){
      tls.AuthenticateAsClient("probe.invalid",null,SslProtocols.Tls12,false);
      var r=ExitTest.Fetch(tls,quality);
      Util.Require(r.Ip=="203.0.113.74"&&(quality?r.Quality.Score==84:r.Country=="JP"),"standalone IP result");
     }
    }
    server.GetAwaiter().GetResult();
   }
   Console.WriteLine("PASS standalone TLS on loopback using HTTP CONNECT, SOCKS5 domain and Windows interface binding");
  }
  // A temporary, pinned certificate on the fixture only. The server never
  // forwards a request. No external DNS, network, or machine trust changes.
  static void Fixture(string binary){
   var listener=new TcpListener(IPAddress.Loopback,0);listener.Start();
   int pidCount=Process.GetProcessesByName("verge-mihomo").Length;
   string root=Path.Combine(Path.GetFullPath("build"),"trace-"+Guid.NewGuid().ToString("N"));
   Util.Root=root;
   try{
    using(var rsa=RSA.Create()){
     rsa.KeySize=2048;
     var req=new CertificateRequest("CN=probe.invalid",rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
     using(var generated=req.CreateSelfSigned(DateTimeOffset.Now.AddMinutes(-5),DateTimeOffset.Now.AddHours(1)))
     // .NET Framework Schannel needs a key container for server credentials.
     // Import transiently and dispose it, with no trust store or PersistKeySet.
     using(var cert=new X509Certificate2(generated.Export(X509ContentType.Pfx))){
      Standalone(listener,cert);
      if(binary==null)return;
      string outbound="- name: isolated\n  type: http\n  server: 127.0.0.1\n  port: "+((IPEndPoint)listener.LocalEndpoint).Port+"\n";
      var result=ExitTest.Run(outbound,"isolated",binary,(port,auth,api,name)=>{
       foreach(int status in new[]{200,429,302}){
        var server=Task.Run(()=>{
         using(var c=listener.AcceptTcpClient()){
          c.SendTimeout=5000;c.ReceiveTimeout=5000;
          var net=c.GetStream();
          Util.Require(Header(net).StartsWith("CONNECT probe.invalid:443 "),"test host");
          Write(net,"HTTP/1.1 200 Connection established\r\n\r\n");
          using(var tls=new SslStream(net,false)){
           tls.AuthenticateAsServer(cert,false,SslProtocols.Tls12,false);
           var header=Header(tls);
           Util.Require(header.StartsWith("GET /api/v1/ip?locale=zh HTTP/1.1\r\nHost: ipnet.coffee\r\n")&&!header.Contains("Authorization")&&!header.Contains("isolated"),"no route details in request");
           var payload=status==200?"{\"ip\":\"203.0.113.99\",\"score\":74,\"network\":{\"isp\":\"本机样例\"}}":"{}";
           Write(tls,"HTTP/1.1 "+status+" Test\r\nContent-Type: application/json\r\nContent-Length: "+Util.U8.GetByteCount(payload)+"\r\nConnection: close\r\n\r\n"+payload);
          }
         }
        });
        using(var tcp=new TcpClient("127.0.0.1",port)){
         tcp.ReceiveTimeout=6000;tcp.SendTimeout=6000;
         var net=tcp.GetStream();ExitTest.Connect(net,"probe.invalid",auth);
         using(var tls=new SslStream(net,false,(s,remote,chain,errors)=>remote!=null&&remote.GetRawCertData().SequenceEqual(cert.RawData))){
          try{tls.AuthenticateAsClient("probe.invalid",null,SslProtocols.Tls12,false);}
          catch{if(server.IsFaulted)Console.WriteLine(server.Exception.GetBaseException());throw;}
          int src=((IPEndPoint)tcp.Client.LocalEndPoint).Port;
          bool rejected=false;try{ExitTest.Match(api,src,"wrong");}catch(InvalidOperationException){rejected=true;}
          Util.Require(rejected,"wrong route accepted");ExitTest.Match(api,src,name);
          Reading data=null;string message="";
          try{data=ExitTest.Fetch(tls,true);}catch(InvalidOperationException e){message=e.Message;}
          server.GetAwaiter().GetResult();
          if(status==200)Util.Require(data!=null&&data.Quality.Score==74&&data.Quality.Network=="本机样例","provider response");
          else Util.Require(data==null&&(status!=429||message.Contains("限流")),"reject redirect and quota");
         }
        }
       }
       return new Reading{Ip="fixture"};
      });
      Util.Require(result.Ip=="fixture","fixture sample");
     }
    }
   }finally{listener.Stop();}
   Util.Require(pidCount==Process.GetProcessesByName("verge-mihomo").Length&&Directory.GetDirectories(root).Length==0,"orphaned process or test directory");
   Console.WriteLine("PASS isolated TLS fixture, verified outbound, HTTP 200/302/429, UTF-8 and core cleanup");
  }
  static int Main(string[] args){
   Console.OutputEncoding=Encoding.UTF8;
   try{
    if(args.Length==2&&args[0]=="dns"){
     var local=LocalProxy.Parse(args[1]);
     local.Binding=Catalog.VerifyLocal(local,new Engine()).Binding;
     using(var path=new VerifiedPath(local)){
      var watch=Stopwatch.StartNew();path.Prove();
      Util.Require(path.Witness.Country!="未知"&&path.Witness.Ip!="","missing exit");
      Console.WriteLine("PASS live Cloudflare trace and DoH control over selected loopback proxy ("+watch.ElapsedMilliseconds+" ms). Address omitted.");
     }
     return 0;
    }
    QualityChecks();
    if(args.Length==1&&args[0]=="standalone"){Fixture(null);return 0;}
    if(args.Length==2&&args[0]=="fixture"){Fixture(args[1]);return 0;}
    var simulated=Reading.Parse("fl=test\nip=2001:db8::1\nloc=JP\n");
    Util.Require(simulated.Country=="JP"&&simulated.Ip=="2001:db8::1","IPv6 parse");
    bool denied=false;
    try{Reading.Parse("ip=127.0.0.1\nloc=US");}catch(InvalidOperationException){denied=true;}
    Util.Require(denied,"loopback should fail");
    string nodes="proxies:\n- type: http\n  name: 'A 01'\n  server: proxy.invalid\n- name: B\n  type: socks5\n  server: other.invalid\nrules:\n- MATCH,A 01\n";
    var section=ExitTest.Selected(nodes,"A 01");
    Util.Require(section.Contains("proxy.invalid")&&!section.Contains("other.invalid")&&!section.Contains("rules:"),"extra outbound");
    Console.WriteLine("PASS IPv6 parsing, loopback rejection, selected block");
    if(args.Contains("offline"))return 0;
    string app=Path.GetFullPath("build");
    Util.Root=Path.Combine(app,"CheckData");
    var s=Session.Open();var e=s.Engine;
    var name=e.Leaf(e.Main);
    Util.Require(Engine.Usable(name)&&e.Exits.ContainsKey(name),"no node selected");
    string raw=Profile.Text(s.Profile.Config);
    string block=ExitTest.Selected(raw,name);
    Console.WriteLine("Selected "+e.Exits[name].Type+" OK, independent block="+(!String.IsNullOrEmpty(block)));
    int count=Process.GetProcessesByName("verge-mihomo").Length;
    if(args.Contains("live")||args.Contains("quality")){
     var clock=Stopwatch.StartNew();
     var r=ExitTest.Verify(s,new Plan(),"follow",name,args.Contains("quality"));
     Console.WriteLine("Verified matched proxy: region parsed="+(r.Country!="未知")+" IP parsed="+(r.Ip!="")+" time="+clock.ElapsedMilliseconds+" ms");
     if(args.Contains("quality")){
      Util.Require(r.Quality!=null&&r.Quality.Score.HasValue,"no valid provider score");
      Console.WriteLine("PASS provider score parsed, complete="+!r.Quality.Incomplete);
     }
    }
    var after=Session.Open();
    Util.Require(count==Process.GetProcessesByName("verge-mihomo").Length,"core left running");
    Util.Require(s.ScriptHash==after.ScriptHash&&s.ConfigHash==after.ConfigHash&&e.Main==after.Engine.Main&&e.Leaf(e.Main)==after.Engine.Leaf(e.Main),"config or selection changed");
    Console.WriteLine("PASS process count, subscription, main group and selected node unchanged.");
    return 0;
   }catch(Exception e){Console.WriteLine(e.GetType().Name+" "+Util.Message(e)+" "+e.StackTrace);return 1;}
  }
 }
}

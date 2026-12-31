using System;
using System.IO;
using System.Diagnostics;
using System.Threading;
using System.Net.Sockets;
using Map=System.Collections.Generic.Dictionary<string,object>;
using System.Net;
using System.Net.Security;
using System.Text;
using System.Linq;
using System.Security.Cryptography;
using System.Security.Cryptography.X509Certificates;
namespace PureIP {
 // Compiled only into routecheck.exe, never into either release binary.
 internal static class RouteFixture {
  static string dir;
  internal static bool VerifyCertificate(object sender,X509Certificate cert,X509Chain chain,SslPolicyErrors errors){
   return cert!=null&&(errors&~SslPolicyErrors.RemoteCertificateChainErrors)==0&&
    File.ReadAllBytes(Path.Combine(dir,"server.cer")).SequenceEqual(cert.GetRawCertData());
  }
  static void MakeCert(){
   using(var rsa=new RSACryptoServiceProvider(2048)){
    rsa.PersistKeyInCsp=false;
    var req=new CertificateRequest("CN=cloudflare-dns.com",rsa,HashAlgorithmName.SHA256,RSASignaturePadding.Pkcs1);
    using(var cert=req.CreateSelfSigned(DateTimeOffset.Now.AddMinutes(-5),DateTimeOffset.Now.AddHours(1))){
     File.WriteAllBytes(Path.Combine(dir,"server.pfx"),cert.Export(X509ContentType.Pfx,"fixture"));
     File.WriteAllBytes(Path.Combine(dir,"server.cer"),cert.RawData);
    }
   }
  }
  static LocalRoute Provider(string kind,string value){
   var v=new LocalRoute{Kind=kind,Name=kind,Port=Int32.Parse(value)};
   v.Binding=Catalog.VerifyLocal(v,new Engine()).Binding;
   return v;
  }
  static int Capture(string package){
   var book=IndependentBook.Open();var app=book.Apps.Single();
   app.Path=Util.Sys(@"System32\curl.exe");
   RouterComponent.Import(package);
   using(RouterComponent.Lock())
   using(var session=new CaptureSession(book,CaptureRules.Identity(app.Route))){
    // Validate the real TUN config, but never start it. Only the loopback
    // listener below can run, and the unmatched branch always rejects.
    RouterComponent.Check(session.Config);
    var config=Util.Read<Map>(session.Config);
    var socket=new TcpListener(IPAddress.Loopback,0);
    socket.Start();int port=((IPEndPoint)socket.LocalEndpoint).Port;socket.Stop();
    config["inbounds"]=new[]{new Map{{"type","mixed"},{"listen","127.0.0.1"},{"listen_port",port}}};
    var routing=config.M("route");
    routing["rules"]=routing.A("rules").Concat(new[]{new Map{{"action","reject"}}}).ToArray();
    var json=Util.J(config);
    Util.Require(!json.Contains("\"tun\"")&&!json.Contains("auto_route"),"must not activate TUN");
    RouterComponent.Check(json);
    using(var child=RouterComponent.Start(false,false)){
     IntPtr job=IntPtr.Zero;
     try{
      job=CaptureController.Guard(child);
      session.Accept(child);RouterComponent.Send(child,json);
      var watch=Stopwatch.StartNew();
      while(!child.HasExited&&Catalog.ListenerPid(port)!=child.Id&&watch.ElapsedMilliseconds<6500)Thread.Sleep(65);
      Util.Require(!child.HasExited&&Catalog.ListenerPid(port)==child.Id,"no local router");
      File.WriteAllText(Path.Combine(dir,"router.txt"),port.ToString(),Util.U8);
      while(!child.HasExited&&!File.Exists(Path.Combine(dir,"quit"))&&watch.ElapsedMilliseconds<28000)Thread.Sleep(40);
      Util.Require(!child.HasExited&&File.Exists(Path.Combine(dir,"quit")),"router process died or timed out");
     }finally{
      if(job!=IntPtr.Zero)Catalog.CloseHandle(job);
      else if(!child.HasExited)child.Kill();
      Util.Require(child.WaitForExit(4000),"component left running");
     }
    }
   }
   return 0;
  }
  static int Main(string[] args){
   Console.OutputEncoding=Encoding.UTF8;
   try{
    if(args.Length==1&&args[0]=="config"){
     var a=new LocalRoute{Name="A",Kind="http",Port=10776,Binding=Util.Hash("A")};
     var b=new LocalRoute{Name="B",Kind="socks5",Port=10777,Binding=Util.Hash("B")};
     var book=new IndependentBook();
     var app=new IndependentApp{Name="示例",Path=@"D:\Apps\测试 (1)\Demo.exe",Folder=true,Route=a};
     app.Sites.Add(new IndependentSite{Host="work.invalid",Route=b});
     app.Sites.Add(new IndependentSite{Host="blocked.invalid",Route=new LocalRoute{Kind="reject"}});
     book.Apps.Add(app);int port=25000;
     var config=CaptureRules.Compose(book,CaptureRules.Identity(a),CaptureRules.Providers(book).Keys.ToDictionary(k=>k,k=>port++),false);
     Console.Write(Util.J(config));return 0;
    }
    dir=Environment.GetEnvironmentVariable("CX_ROUTE_FIXTURE");
    Util.Require((Util.Under(dir,AppDomain.CurrentDomain.BaseDirectory)||Util.Same(dir,AppDomain.CurrentDomain.BaseDirectory.TrimEnd('\\'))&&args.Length==0)&&Path.GetFileName(dir).StartsWith("route-test-"),"isolated directory required");
    Util.Root=Path.Combine(dir,"CX-Data");
    Profile.DirectoryPath=Path.Combine(dir,"absent-profile");
    if(args.Length==2&&args[0]=="router")return Capture(Path.GetFullPath(args[1]));
    if(args.Length==1&&args[0]=="powershell"){
     using(var relay=new AppRelay(IndependentBook.Open().Apps.Single())){
      var start=Terminal.Prepare(relay.Port,false);
      // A hidden PowerShell with no console may skip stdin entirely. Execute
      // the probe at the end of the exact same initialization command.
      Util.Require(start.Arguments.EndsWith("\"")&&start.Arguments.Contains("-NoExit -Command"),"shell init");
      start.Arguments=start.Arguments.Substring(0,start.Arguments.Length-1).Replace("-NoExit ","")+
       "; $ErrorActionPreference='Stop'; if((Invoke-WebRequest -UseBasicParsing 'http://docs.work.invalid/').Content.ToString() -eq 'http' -and (Invoke-RestMethod 'http://work.invalid/') -eq 'socks5'){exit 0}; exit 2\"";
      start.CreateNoWindow=start.RedirectStandardOutput=start.RedirectStandardError=true;
      using(var shell=Process.Start(start)){
       relay.Start(shell);
       if(!shell.WaitForExit(17000)){shell.Kill();throw new InvalidOperationException("PowerShell timeout");}
       if(shell.ExitCode!=0)throw new InvalidOperationException("PowerShell: "+shell.StandardError.ReadToEnd()+" "+shell.StandardOutput.ReadToEnd());
      }
     }
     return 0;
    }
    if(args.Length==2&&args[0]=="isolated"){
     var port=IndependentBook.Open().Apps.Single().Route.Port;
     var outbound="- name: isolated\n  type: http\n  server: isolated.invalid\n  port: "+port+"\n";
     string hosts="hosts:\n  'isolated.invalid': '127.0.0.1'\n";
     var reading=ExitTest.Run(outbound,"isolated",Path.GetFullPath(args[1]),(n,token,api,target)=>{
      using(var path=new VerifiedPath(n,token,api,target)){
       path.Prove();Util.Require(path.Resolve("sample.invalid").ToString()=="203.0.113.15","selected route DoH");
       return path.Witness;
      }
     },hosts);
     Util.Require(reading.Country=="SG","isolated trace");
     return 0;
    }
    if(args.Length==0){
     // A normal, separately launched Windows EXE which honors the proxy.
     var proxy=new Uri(Environment.GetEnvironmentVariable("HTTPS_PROXY"));
     Util.Require(proxy.Host=="127.0.0.1","no loopback proxy");
     var request=(HttpWebRequest)WebRequest.Create("http://demo.invalid/launch");
     request.Proxy=new WebProxy(proxy,false);request.Timeout=10000;
     using(var response=request.GetResponse())
     using(var body=new StreamReader(response.GetResponseStream()))
      File.WriteAllText(Path.Combine(dir,"launched.txt"),body.ReadToEnd(),Util.U8);
     return 0;
    }
    if(args[0]=="init"){
     MakeCert();
     var http=Provider("http",args[1]);var socks=Provider("socks5",args[2]);
     var book=VpnBook.Open();book.Store(http);book.Store(socks);
     var app=new IndependentApp{Path=Catalog.LaunchPath(Path.Combine(dir,"Demo.exe")),Name="示例工具",Route=http};
     app.Sites.Add(new IndependentSite{Host="work.invalid",Route=socks});
     app.Sites.Add(new IndependentSite{Host="docs.work.invalid",Suffix=false,Route=http});
     app.Sites.Add(new IndependentSite{Host="blocked.invalid",Route=new LocalRoute{Kind="reject"}});
     IndependentBook.Open().Save(app);return 0;
    }
    return Terminal.Execute(args);
   }catch(Exception e){Console.Error.WriteLine(e);return 1;}
  }
 }
}

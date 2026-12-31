using System;
using System.IO;
using System.Text;
using System.Linq;
using System.Net;
using System.Collections.Generic;
using PureIP;
partial class Suite {
 static void IndependentTests(){
  var original=Util.Root;
  var temp=Path.Combine(Path.GetFullPath("build"),"apps-unit-"+Util.Id());
  Util.Root=temp;
  try{
   var a=new LocalRoute{Name="工作线路",Kind="http",Port=10182,Binding=Util.Hash("gateway")};
   var b=new LocalRoute{Name="备用",Kind="socks5",Port=10183,Binding=Util.Hash("agent")};
   var app=new IndependentApp{Name="示例",Path=@"D:\Test\Demo (1)\test.exe",Route=a,Folder=true};
   app.Sites.Add(new IndependentSite{Host="example.org",Route=b});
   app.Sites.Add(new IndependentSite{Host="example.org",Suffix=false,Route=a});
   app.Sites.Add(new IndependentSite{Host="no.example.org",Route=new LocalRoute{Kind="reject"}});
   app.Validate();
   Check(app.Covers(@"d:\test\demo (1)\bin\helper.exe")&&!app.Covers(@"d:\test\demo (1) copy\tool.exe"),"explicit directory boundary");
   Check(app.Resolve("example.org")==a&&app.Resolve("NOTexample.org")==a&&app.Resolve("A.EXAMPLE.ORG.")==b,"exact and suffix");
   Check(app.Resolve("a.no.example.org").Kind=="reject"&&app.Providers().Count()==2,"specific reject and unique providers");
   var preview=new IndependentBook{Apps=new List<IndependentApp>{app}};
   string pattern=CaptureRules.Pattern(app);
   Check(System.Text.RegularExpressions.Regex.IsMatch(@"D:\Test\Demo (1)\sub\child.exe",pattern)&&
    !System.Text.RegularExpressions.Regex.IsMatch(@"D:\Test\Demo (1) copy\foreign.exe",pattern),"capture directory pattern");
   var akey=CaptureRules.Identity(a);var bkey=CaptureRules.Identity(b);
   var ports=new Dictionary<string,int>{{akey,18090},{bkey,18091}};
   var cfg=CaptureRules.Compose(preview,bkey,ports,false);
   var input=cfg.A("inbounds").OfType<Dictionary<string,object>>().Single();
   var doh=cfg.M("dns").A("servers").OfType<Dictionary<string,object>>().Single();
   Check(input.B("strict_route")&&input.B("auto_route")&&input.S("dns_mode")=="hijack"&&input.A("address").Count()==2,"strict dual stack TUN DNS mode");
   Check(doh.S("server")=="1.1.1.1"&&doh.S("detour")=="verified-2"&&doh.M("tls").S("server_name")==VerifiedPath.Resolver,"one literal DoH upstream via chosen relay");
   var rules=cfg.M("route").A("rules").OfType<Dictionary<string,object>>().ToArray();
   Check(rules[0].S("action")=="hijack-dns"&&rules[0].N("port")==53&&rules[1].S("network")=="udp"&&rules[1].S("action")=="reject","DNS before UDP reject");
   Check(rules[3].S("action")=="reject"&&rules[4].ContainsKey("domain")&&rules[5].ContainsKey("domain_suffix")&&rules.Last().S("outbound")=="verified-1","capture site priority and no silent direct route");
   Reject(()=>CaptureRules.Compose(preview,"missing",ports,false),"unknown DNS route");
   var collision=Util.Clone(app);collision.Id=Util.Id();collision.Name="Helper";collision.Path=@"D:\Test\Demo (1)\child.exe";collision.Folder=false;preview.Apps.Add(collision);
   Reject(()=>CaptureRules.Validate(preview),"capture folder overlap");
   collision.Path=@"D:\Test\Other\child.exe";collision.Pins[akey]="203.0.113.5";app.Pins[akey]="203.0.113.4";
   Reject(()=>CaptureRules.Validate(preview),"conflicting IP locks");
   app.Pins.Clear();
   var book=IndependentBook.Open();var stale=IndependentBook.Open();
   book.Save(app);
   Reject(()=>stale.Save(app),"independent stale file");
   var current=IndependentBook.Open();
   Check(current.Find("示例").Id==app.Id&&current.Find(app.Path).Id==app.Id&&current.Find(app.Id).Name==app.Name,"independent aliases");
   var edit=Util.Clone(app);edit.Id=Util.Id();edit.Path=@"D:\Demo\other.exe";
   Reject(()=>book.Save(edit),"unique name");
   edit.Name=app.Id;Reject(()=>book.Save(edit),"alias collision");
   edit.Name="Other";
   foreach(var bad in new[]{@"\\host\share\demo.exe",@"D:\Windows\..\demo.exe",@"D:\system\svchost.exe",@"D:\tools\sing-box.exe",@"D:\tools\wrong.bat",@"C:\x.exe:alt.exe"}){
    var invalid=Util.Clone(edit);invalid.Path=bad;
    Reject(invalid.Validate,"local paths only "+bad);
   }
   edit.Route.Binding=VpnDiscovery.Identity("exe",edit.Path);
   Reject(edit.Validate,"reject provider as client");
   edit=Util.Clone(app);edit.Sites.Add(edit.Sites[0]);Reject(edit.Validate,"duplicate names");
   edit=Util.Clone(app);edit.Pins["x"]="203.0.113.1";Reject(edit.Validate,"unrecognized pin");
   edit.PrunePins();Check(edit.Pins.Count==0,"pins are bound to endpoint");
   edit.Pins[Util.Hash(VerifiedPath.Key(edit.Route))]="192.168.0.10";Reject(edit.Validate,"bad pin");
   book.Remove(app.Id);Check(IndependentBook.Open().Apps.Count==0,"independent delete");
   File.WriteAllText(IndependentBook.FileName,"bad");
   Reject(()=>book.Save(app),"preserve corrupted file");
   Check(File.ReadAllText(IndependentBook.FileName)=="bad","no overwrite");
   var entry=new Catalog.Listener{Port=19042,Pid=123,Created=45};
   var owner=Catalog.ServiceListener(entry,"sing-box.exe",new Engine());
   Check(owner!=null&&owner.Suggested&&owner.Binding.Length==64,"service-only recognizable provider");
   entry.Created++;
   Check(Catalog.ServiceListener(entry,"sing-box.exe",new Engine()).Binding!=owner.Binding,"service port restart");
   Check(Catalog.ServiceListener(entry,"other.exe",new Engine())==null&&Catalog.ServiceListener(entry,"sing-box.exe",new Engine{ServerPid=123})==null,"no unknown or current services");
  }finally{
   if(File.Exists(IndependentBook.FileName))File.Delete(IndependentBook.FileName);
   if(Directory.Exists(temp))Directory.Delete(temp);
   Util.Root=original;
  }
  var e=new Engine{Main="Group"};e.Exits.Add("Group",new Exit{Name="Group",Type="Selector",IsGroup=true});
  var dns=new DomainRule{Dns="https://1.1.1.1/dns-query",DnsViaRoute=true,Host="example.net"};
  Check(Compiler.RoutedDns(dns,new Plan(),e)=="https://1.1.1.1/dns-query#Group","DoH follows selected route");
  foreach(var target in new[]{"direct","reject","dns"}){dns.Target=target;Reject(()=>Compiler.RoutedDns(dns,new Plan(),e),"DoH needs proxy");}
  dns.Target="follow";dns.Dns="https://example.net/dns-query";Reject(()=>Compiler.RoutedDns(dns,new Plan(),e),"avoid resolver bootstrap");
  dns.Dns="1.1.1.1";Reject(()=>Compiler.RoutedDns(dns,new Plan(),e),"no plaintext routed DNS");
  Check(ExitTest.ServerName("- name: Demo\n  server: 'example.net'\n")=="example.net"&&ExitTest.ServerName("- {\"server\":\"203.0.113.18\"}")=="","bootstrap only hostname");
  Reject(()=>ExitTest.ServerName("- name: Demo\n  server: a.example\n  server: b.example\n"),"ambiguous server");
  Check(Terminal.BrowserArgs(new LocalRoute{Kind="http",Port=15339}).Any(x=>x.StartsWith("--host-resolver-rules=MAP * ~NOTFOUND")),"Chromium does not resolve externally");
  string valid=@"{""Status"":0,""TC"":false,""Question"":[{""name"":""a.test."",""type"":1}],""Answer"":[{""name"":""a.test"",""type"":5,""data"":""b.test.""},{""name"":""b.test."",""type"":1,""data"":""203.0.113.18""},{""name"":""wrong.test"",""type"":1,""data"":""203.0.113.11""}]}";
  Check(VerifiedPath.Answers(valid,"a.test",false).Single().ToString()=="203.0.113.18","DNS CNAME only");
  foreach(var bad in new[]{"null","{}",valid.Replace("false","true"),valid.Replace("false","null"),valid.Replace(":0",":3"),valid.Replace("a.test.","c.test."),valid.Replace("b.test.","a.test."),valid.Replace("203.0.113.18","127.0.0.1"),valid.Replace("203.0.113.18","::ffff:10.0.0.1"),valid.Replace("203.0.113.18","fd00::2")})
   Reject(()=>VerifiedPath.Answers(bad,"a.test",false),"reject invalid DoH answers");
  Reject(()=>VerifiedPath.Answers(valid,"a.test",true),"verify requested record type");
  string basic="GET http://sample.test/path?q=2 HTTP/1.1\r\nHost: sample.test";
  var http=RelayRequest.Parse(basic+"\r\nProxy-Authorization: Basic eA==");
  Check(Encoding.ASCII.GetString(http.Head)=="GET /path?q=2 HTTP/1.1\r\nHost: sample.test\r\nConnection: close\r\n\r\n","HTTP origin form");
  var connect=RelayRequest.Parse("CONNECT [2606:4700:4700::1111]:443 HTTP/1.1\r\nHost: [2606:4700:4700::1111]:443");
  Check(connect.Tunnel&&connect.Port==443&&connect.Host=="2606:4700:4700::1111","CONNECT IPv6 literal");
  foreach(var bad in new[]{basic+"x",basic+"\r\nHost: sample.test",basic+"\r\nContent-Length: 0\r\nTransfer-Encoding: chunked",basic+"\r\nContent-Length: -1",basic+"\r\n Folded: a",basic+"\r\nUpgrade: abc","CONNECT user@demo.test:443 HTTP/1.1","CONNECT 127.0.0.1:9000 HTTP/1.1","GET http://192.168.1.1/ HTTP/1.1","GET file:///x HTTP/1.1","GET http://x.local/ HTTP/1.1"})
   Reject(()=>RelayRequest.Parse(bad),"reject ambiguous or private HTTP");
  string response="HTTP/1.1 200 OK\r\nContent-Type: text/plain\r\nContent-Length: 2\r\n\r\nOK";
  using(var stream=new MemoryStream(Encoding.ASCII.GetBytes(response+response))){
   Check(DnsHttp.Response(stream,"text/plain")=="OK"&&DnsHttp.Response(stream,"text/plain")=="OK","HTTP response boundaries");
  }
  foreach(var bad in new[]{response.Replace("200","301"),response.Replace("text/plain","text/html"),response.Replace("2\r\n\r\n","65537\r\n\r\n"),response.Replace("2\r\n\r\n","2\r\nTransfer-Encoding: chunked\r\n\r\n"),response.Substring(0,response.Length-1)}){
   bool denied=false;
   try{DnsHttp.Response(new MemoryStream(Encoding.ASCII.GetBytes(bad)),"text/plain");}catch(IOException){denied=true;}catch(InvalidOperationException){denied=true;}
   Check(denied,"reject malformed HTTP response");
  }
 }
}

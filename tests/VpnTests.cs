using System;
using System.Diagnostics;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Text;
using PureIP;

partial class Suite {
 static void VpnTests(){
  var hints=VpnDiscovery.Hints("http=localhost:45678;https=127.0.0.1:45678;socks=127.0.0.1:40123","socks5h://localhost:31111","http://127.0.0.1:45678");
  Check(hints.Count==3&&hints[45678].Source=="系统代理"&&hints[45678].Kind=="http"&&hints[40123].Kind=="socks5"&&hints[31111].Source=="环境变量","local proxy hints");
  foreach(var raw in new[]{"https://host.invalid:1","http://user:pass@127.0.0.1:8080","http://127.0.0.1.evil.invalid:8080","http://127.0.0.1:0","socks5://127.0.0.1:65536","socks5://localhost:1000?q=x","file:///a.pac"}){
   Check(VpnDiscovery.Hints(raw).Count==0,"reject unsupported static proxy");
   Reject(()=>LocalProxy.Parse(raw),"reject unsafe CLI endpoint");
  }
  var e=new Engine{ServerPid=200,Port=19808,HttpPort=19809,Ports=new List<int>{19810}};
  Func<int,int,Catalog.Listener> row=(port,pid)=>new Catalog.Listener{Port=port,Pid=pid,Address=0x0100007F};
  var all=new[]{row(45678,101),row(45678,101),row(50001,102),row(8080,103),row(2345,200),row(19808,101),row(19809,101),row(19810,101),
   row(19811,101),row(19812,4),row(19813,101),row(19813,102),row(19814,104),row(19815,105),row(19816,106),
   new Catalog.Listener{Port=30000,Address=1,Pid=101},new Catalog.Listener{Port=31111,Pid=101}};
  Func<int,string> file=id=>id==101?@"D:\Example\MyLocalClient.exe":id==102?@"D:\Client\sing-box.exe":id==104?@"D:\Other\mihomo.exe":id==105?@"C:\Windows\System32\svchost.exe":id==106?"":@"D:\Tools\Editor.exe";
  var candidates=VpnDiscovery.Ports(all,file,hints,e,new[]{19811}).ToList();
  Check(candidates.Count==5&&candidates.Single(x=>x.Port==31111).Wildcard,"dedupe and reject reserved, inaccessible, managed and ambiguous owners");
  Check(!candidates.Single(x=>x.Port==8080).Suggested,"common web port alone is not a VPN");
  Check(candidates.Single(x=>x.Port==50001).Suggested&&candidates.Single(x=>x.Port==19814).Suggested,"distinct client and independent core detected");
  Check(!Catalog.AllowedProvider(@"D:\Client\clash-verge.exe",e,123),"controller UI is not a proxy");
  var v6=LocalProxy.Parse("socks5h://[::1]:50123");
  Check(v6.IPv6&&LocalProxy.UriFor(v6)=="socks5h://[::1]:50123"&&v6.Definition().S("server")=="::1","local IPv6 proxy endpoint");
  var sample=row(50123,101);sample.IPv6=true;
  var duo=VpnDiscovery.Ports(new[]{sample,row(50123,101)},file,VpnDiscovery.Hints("socks=[::1]:50123"),e,new int[0]).ToArray();
  Check(duo.Length==2&&duo.Single(n=>n.Suggested).IPv6&&duo.Single(n=>n.IPv6).Matches(v6),"IPv4 and IPv6 owners not conflated");
  var localHint=VpnDiscovery.Hints("socks=localhost:50123");
  Check(VpnDiscovery.Ports(new[]{sample},file,localHint,e,new int[0]).Single().Suggested,"localhost can point at an IPv6-only app");
  Check(!VpnDiscovery.Ports(new[]{sample},file,VpnDiscovery.Hints("127.0.0.1:50123"),e,new int[0]).Single().Suggested,"IPv4 literal cannot promote IPv6");
  Check(!VpnDiscovery.Ports(new[]{sample,row(50123,103)},file,localHint,e,new int[0]).Single(s=>s.IPv6).Suggested,"ambiguous localhost leaves second owner unselected");
  Reject(()=>LocalProxy.Parse("http://[::]:1081"),"non-loopback v6 rejected");
  var chosen=candidates.Single(x=>x.Port==45678);
  Check(chosen.Suggested&&chosen.Owner=="MyLocalClient.exe"&&chosen.Hint=="http","unknown product with system proxy");
  var local=chosen.Create("http");
  Check(chosen.Matches(local)&&!Util.J(local).Contains("D:"),"local binding without path");
  chosen.Binding=VpnDiscovery.Identity("exe",file(103));Check(!chosen.Matches(local),"recycled port rejected");
  var ethernet=NetworkInterfaceType.Ethernet;
  Check(VpnDiscovery.Driver("Company", "Unknown",ethernet,1,"")=="虚拟网卡","generic virtual adapter");
  Check(VpnDiscovery.Driver("VPN", "Ethernet",ethernet,4,"")=="","physical adapter excluded");
  Check(VpnDiscovery.Driver("VPN", "Ethernet",ethernet,0,"")=="","a renamed ethernet card is not VPN evidence");
  Check(VpnDiscovery.Driver("Business", "WAN Miniport (IKEv2)",NetworkInterfaceType.Ppp,0,"").StartsWith("Windows"),"Windows VPN");
  Check(VpnDiscovery.Driver("Office","WireGuard Tunnel",(NetworkInterfaceType)53,1,"")=="WireGuard","WireGuard");
  Check(VpnDiscovery.Driver("Other","TAP-Windows Adapter V9",ethernet,1,"").Contains("TAP"),"OpenVPN");
  Check(VpnDiscovery.Driver("Tail","Tailscale Tunnel",ethernet,1,"")=="组网适配器","overlay network separated");
  Check(VpnDiscovery.Driver("Gateway","Unknown",NetworkInterfaceType.Tunnel,0,"")!="","unbranded tunnel");
  foreach(var desc in new[]{"Teredo Tunneling","Hyper-V Virtual Ethernet Adapter","Microsoft Wi-Fi Direct","TAP-Windows Packet Filter","VMware Network Adapter","WAN Miniport (PPPOE)"})
   Check(VpnDiscovery.Driver("Connected",desc,ethernet,1,"")=="","exclude unrelated virtual devices");
  Check(VpnDiscovery.Driver("MyTun","WireGuard",ethernet,1,"mytun")=="","managed tunnel excluded by name");
  Check(!VpnDiscovery.UsableAddress(IPAddress.Loopback)&&!VpnDiscovery.UsableAddress(IPAddress.Parse("169.254.20.2"))&&!VpnDiscovery.UsableAddress(IPAddress.Parse("fe80::1234"))&&VpnDiscovery.UsableAddress(IPAddress.Parse("10.7.0.1")),"usable interface addresses");
  byte[] table=new byte[4+5*56];table[0]=5;
  for(int i=0;i<5;i++){int k=4+56*i;table[k+16]=(byte)new[]{8,9,9,10,11}[i];table[k+20]=(byte)(i==4?2:3);table[k+4]=(byte)new[]{0,128,128,255,0}[i];if(i==2)table[k]=128;}
  var routes=VpnDiscovery.RouteFlags(table);
  Check(routes.Count==3&&routes[8]==1&&routes[9]==6&&routes[10]==0,"default, split /1, partial and invalid route distinction");
  Check(VpnDiscovery.RouteFlags(new byte[]{10,0,0,0}).Count==0,"truncated route list");
  var old=Util.Read<Plan>(@"{""Version"":3,""Locals"":[{""Kind"":""http"",""Name"":""existing"",""Port"":12345}]}").Upgrade();
  Check(old.Version==Plan.CurrentVersion&&old.Locals.Single().Binding=="","v3 local route compatibility");
  var v4=Util.Read<Plan>(@"{""Version"":4,""Domains"":[{""Host"":""old.test"",""Dns"":""1.1.1.1""}]}").Upgrade();
  Check(!v4.Domains.Single().DnsViaRoute&&v4.Domains.Single().Dns=="1.1.1.1","v4 resolver unchanged");
  var socks=LocalProxy.Parse("socks5://127.0.0.1:12345");
  var browser=Terminal.ForProgram(socks,@"C:\Apps\chrome.exe");
  Check(browser.Arguments.Contains("--proxy-server=socks5://127.0.0.1:12345")&&browser.EnvironmentVariables["ALL_PROXY"]=="socks5h://127.0.0.1:12345","browser and tool proxy formats");
  Check(!Terminal.ForProgram(socks,@"C:\Apps\Other.exe").Arguments.Contains("--proxy")&&Terminal.Commands(12345,false,"socks5").Contains("socks5h://"),"generic tool receives environment only");
  Reject(()=>Terminal.ForProgram(local,file(101)),"no proxy self-launch");
  Reject(()=>Catalog.LaunchPath(@"\\server\share\app.exe"),"nonlocal launch rejected");
  Reject(()=>Catalog.LaunchPath(@"D:\apps\text.txt"),"non-EXE launch rejected");
  var original=Util.Root;
  try{
   Util.Root=Path.Combine(Path.GetFullPath("build"),"book-"+Guid.NewGuid().ToString("N"));
   var first=VpnBook.Open();var stale=VpnBook.Open();first.Store(local);
   var book=VpnBook.Open();Check(book.Find(local.Id).Name==local.Name&&book.Find(local.Name).Binding==local.Binding,"favorite roundtrip");
   Reject(()=>stale.Store(local),"stale writer");
   var dup=Util.Clone(local);dup.Id=Util.Id();dup.Name="second";Reject(()=>book.Store(dup),"duplicate favorite");
   var data=Path.Combine(Util.Root,"vpn-favorites.json");
   book.Remove(local.Id);Check(VpnBook.Open().Saved.Count==0,"remove favorite");
   File.WriteAllText(data,"broken");Reject(()=>VpnBook.Open(),"corrupt favorites rejected");
   Check(File.ReadAllText(data)=="broken","corrupt favorites untouched");
  }finally{Util.Root=original;}
 }
 static void VpnIntegration(string[] args){
  Util.Root=Path.Combine(Path.GetFullPath("build"),"vpn-"+Guid.NewGuid().ToString("N"));
  Profile.DirectoryPath=Path.Combine(Util.Root,"no-controller");
  var engine=new Engine();
  var ports=args.Skip(1).Select(Int32.Parse).ToArray();
  var snapshot=VpnDiscovery.Read(engine,new string[0],new int[0]);
  var local=ports.Select((port,i)=>snapshot.Items.Single(s=>s.Port==port&&s.IPv6==(i==5))).ToArray();
  var http=LocalProxy.Identify(local[0],engine,"");
  var picked=Catalog.LaunchPath(Environment.GetEnvironmentVariable("CX_VPN_TEST_CLIENT"));
  Check(Catalog.RunningPaths().Contains(picked),"file picker and process snapshot agree across junctions");
  Reject(()=>Terminal.ForProgram(http,picked),"resolved path cannot relaunch the provider through itself");
  var socks=LocalProxy.Identify(local[1],engine,"");
  Check(http.Kind=="http"&&socks.Kind=="socks5","automatic HTTP and SOCKS5 detection");
  Reject(()=>LocalProxy.Identify(local[2],engine,"http"),"ordinary HTTP 200 is not a proxy");
  Reject(()=>LocalProxy.Identify(local[3],engine,"http"),"HTTP authentication");
  Reject(()=>LocalProxy.Identify(local[4],engine,"socks5"),"SOCKS authentication");
  var swapped=Util.Clone(http);swapped.Binding=Util.Hash("different-program");
  Reject(()=>Catalog.Test(swapped,engine,false),"process ownership changed");
  var auth=local[0].Pid;local[0].Pid=auth+1;
  Reject(()=>LocalProxy.Identify(local[0],engine,"http"),"PID changed since snapshot");local[0].Pid=auth;
  Reject(()=>Catalog.VerifyLocal(http,new Engine{ServerPid=auth}),"managed provider refused");
  var book=VpnBook.Open();http.Name="Local HTTP";socks.Name="Local SOCKS";book.Store(http);book.Store(socks);
  var sys=Environment.Is64BitOperatingSystem&&!Environment.Is64BitProcess?"Sysnative":"System32";
  var curl=Util.Sys(sys+@"\curl.exe");
  string before=Environment.GetEnvironmentVariable("HTTP_PROXY");
  foreach(var route in new[]{http,socks}){
   var extra=new[]{"--",curl,"--disable","--silent","--show-error","--fail","--max-time","4","http://vpn-fixture.invalid/"};
   Check(Terminal.Execute(new[]{"--run","--vpn",route.Name}.Concat(extra).ToArray())==1,"favorite CLI requires DNS");
   Check(Terminal.Execute(new[]{"--run","--proxy",LocalProxy.UriFor(route.Kind,route.Port)}.Concat(extra).ToArray())==1,"one-off CLI requires DNS");
  }
  if(local.Length>5){
   var ipv6=LocalProxy.Identify(local[5],engine,"http");
   if(!Catalog.TcpListeners().Any(x=>x.Local&&x.Port==ipv6.Port))
    Check(LocalProxy.Parse("http://localhost:"+ipv6.Port).IPv6,"literal localhost picks the IPv6-only listener");
   Check(ipv6.IPv6&&Terminal.Execute(new[]{"--run","--proxy",LocalProxy.UriFor(ipv6),"--",curl,"--disable","--silent","--show-error","--fail","--max-time","4","http://vpn-fixture.invalid/"})==1,"IPv6 real listener, DNS preflight required");
   Console.WriteLine("PASS IPv6 loopback owner detection and DNS requirement");
  }
  Check(before==Environment.GetEnvironmentVariable("HTTP_PROXY")&&!Directory.Exists(Profile.DirectoryPath),"parent and missing controller untouched");
  Console.WriteLine("PASS standalone discovery, HTTP proof, SOCKS5, owner change, web false positive, auth, favorite and direct CLI");
 }
}

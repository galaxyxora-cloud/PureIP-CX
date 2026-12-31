using System;
using System.Linq;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text;

namespace PureIP {
 // Never write the user's registry, shell profile or global proxy preferences.
 internal static class Terminal {
  const string Bypass="localhost,127.0.0.1,::1";
  static readonly string[] Keys={"HTTP_PROXY","HTTPS_PROXY","ALL_PROXY","NO_PROXY","NODE_USE_ENV_PROXY"};
  internal static int Allocate(Plan plan,Engine engine,int previous=0){
   var used=new HashSet<int>(engine.Ports.Concat(plan.Programs.Select(a=>a.TerminalPort)).Concat(plan.Locals.Select(l=>l.Port)));
   used.Add(previous);
   for(int i=0;i<12;i++){
    var test=new TcpListener(IPAddress.Loopback,0);
    try{
     test.ExclusiveAddressUse=true;test.Start();
     int port=((IPEndPoint)test.LocalEndpoint).Port;
     if(port>=1024&&!used.Contains(port))return port;
    }finally{test.Stop();}
   }
   throw new InvalidOperationException("暂时没有空闲的本机端口，请稍后重试。");
  }
  internal static void CheckPorts(Engine e,Layer old,Layer next){
   if(next.Listeners.Count==0)return;
   var used=IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners();
   foreach(var item in next.Listeners){
    int port=item.N("port");
    bool prior=old.Listeners.Any(m=>m.N("port")==port&&m.S("name")==item.S("name"));
    if(!used.Any(x=>x.Port==port))continue;
    Util.Require(prior&&e.ServerPid>0&&Catalog.ListenerPid(port,true)==e.ServerPid,"专属端口 "+port+" 已被占用，打开应用详情重新分配后再试。");
   }
  }
  internal static void VerifyPorts(Engine e,Layer old,Layer next){
   if(old.Listeners.Count+next.Listeners.Count==0)return;
   var active=next.Listeners.Select(m=>m.N("port")).ToArray();
   var removed=old.Listeners.Select(m=>m.N("port")).Except(active).ToArray();
   for(int i=0;i<10;i++){
    if(e.ServerPid>0&&active.All(p=>Catalog.ListenerPid(p,true)==e.ServerPid)&&removed.All(p=>Catalog.ListenerPid(p)!=e.ServerPid))return;
    System.Threading.Thread.Sleep(80);
   }
   throw new InvalidOperationException("专属端口未由当前内核在本机正确开启或关闭，请检查端口占用。");
  }
  internal static int Shared(Engine e){return e.Port>0?e.Port:e.HttpPort;}
  internal static int CheckedPort(Session current,string app){
   var live=Session.Open(false);var e=live.Engine;
   if(current!=null)Util.Require(live.Profile.Uid==current.Profile.Uid&&live.ConfigHash==current.ConfigHash&&live.ScriptHash==current.ScriptHash,"订阅配置有变化，请先按 F5 刷新。");
   Util.Require(e.Mode=="rule","请先将 Clash 切换到规则模式。");
   var raw=Profile.Text(live.Profile.Config);
   Util.Require(Util.Hash(raw)==live.ConfigHash&&Util.Hash(Profile.Text(live.Profile.Script))==live.ScriptHash,"订阅正在更新，请稍后重试。");
   Session.CheckLive(e,raw);
   int port=Shared(e);
   if(!String.IsNullOrEmpty(app)){
    var pack=live.Existing;
    Util.Require(pack!=null,"此订阅尚未启用专属终端。");
    var matches=pack.Plan.Programs.Where(a=>a.TerminalPort!=0&&(Util.Same(a.Id,app)||Util.Same(a.Name,app)||Util.Same(a.Path,app))).ToArray();
    Util.Require(matches.Length==1,"找不到唯一的专属终端。请先应用规则，重名时使用应用 ID 或完整路径。");
    var target=matches[0];port=target.TerminalPort;
    foreach(var route in pack.Plan.Locals){
     if(target.Uses(route.Key())||target.Uses("default")&&pack.Plan.Default==route.Key())
      Catalog.VerifyLocal(route,e);
    }
    // Validate the applied block in memory. A recycled port on the same
    // process is not sufficient evidence that the selected rule is active.
    new Overlay(raw).Apply(pack.Layer,new Layer());
    Util.Require(pack.Layer.Listeners.Any(x=>x.S("name")==target.Inbound()&&x.N("port")==port&&x.S("listen")=="127.0.0.1"&&x.S("type")=="http")&&
     e.Rules.Any(r=>r.S("type")=="InName"&&r.S("payload")==target.Inbound()),"专属终端规则尚未生效，请重新应用订阅。");
   }
   Util.Require(port>0&&port<=65535,"当前内核未开启可用的混合或 HTTP 端口。");
   Util.Require(e.ServerPid>0&&Catalog.ListenerPid(port,!String.IsNullOrEmpty(app))==e.ServerPid,"无法确认此端口属于当前 Clash 内核，未开启代理。请刷新后重试。");
   live.Profile.Check();
   return port;
  }
  static string Value(string key,int port,string kind,bool ipv6){
   return key=="NO_PROXY"?Bypass:key=="NODE_USE_ENV_PROXY"?(kind=="http"?"1":"0"):LocalProxy.UriFor(kind,port,ipv6);
  }
  internal static string Commands(int port,bool cmd,string kind="http",bool ipv6=false){
   return String.Join(cmd?" && ":"; ",Keys.Select(k=>cmd?"set \""+k+"="+Value(k,port,kind,ipv6)+"\"":"$env:"+k+"='"+Value(k,port,kind,ipv6)+"'"));
  }
  internal static ProcessStartInfo Prepare(int port,bool cmd,string[] command=null,string kind="http",bool ipv6=false){
   var sys=Environment.Is64BitOperatingSystem&&!Environment.Is64BitProcess?"Sysnative":"System32";
   var exe=Util.Sys(sys+(cmd?@"\cmd.exe":@"\WindowsPowerShell\v1.0\powershell.exe"));
   var args=cmd?"/d":"-NoLogo -NoProfile";
   if(command==null&&!cmd&&kind=="http"){
    // Windows PowerShell 5.1 web cmdlets can ignore HTTP_PROXY. Set their
    // proxy in this new process only. Never run content supplied by a child.
    string url=LocalProxy.UriFor(kind,port,ipv6);
    string setup="[System.Net.WebRequest]::DefaultWebProxy=[System.Net.WebProxy]::new('"+url+"',$false);"+
     "$PSDefaultParameterValues['Invoke-WebRequest:Proxy']='"+url+"';"+
     "$PSDefaultParameterValues['Invoke-RestMethod:Proxy']='"+url+"'";
    args+=" -NoExit -Command "+Quote(setup);
   }
   if(command!=null){
    Util.Require(command.Length>0&&!String.IsNullOrWhiteSpace(command[0]),"请在 --run 后提供可执行命令。");
    exe=command[0];args=String.Join(" ",command.Skip(1).Select(Quote));
   }
   var start=new ProcessStartInfo(exe,args){UseShellExecute=false};
   foreach(string k in Keys)start.EnvironmentVariables[k]=Value(k,port,kind,ipv6);
   return start;
  }
  internal static bool Browser(string exe){
   return System.Text.RegularExpressions.Regex.IsMatch(Path.GetFileName(exe),@"(?i)^(chrome|msedge|brave|vivaldi|chromium|opera)\.exe$");
  }
  internal static string[] BrowserArgs(LocalRoute route){
   return new[]{"--proxy-server="+LocalProxy.UriFor(route).Replace("socks5h:","socks5:"),
    "--host-resolver-rules=MAP * ~NOTFOUND, EXCLUDE localhost, EXCLUDE 127.0.0.1, EXCLUDE [::1]","--disable-quic"};
  }
  internal static ProcessStartInfo ForProgram(LocalRoute route,string exe){
   Util.Require(!String.IsNullOrWhiteSpace(exe)&&!Catalog.Blocked(exe)&&VpnDiscovery.Client(exe)=="","不能通过该出口启动系统组件或 VPN 客户端。");
   Util.Require(route.Binding!=VpnDiscovery.Identity("exe",exe),"不能让本机代理通过自身启动。");
   var command=new List<string>{exe};
   if(Browser(exe))command.AddRange(BrowserArgs(route));
   var start=Prepare(route.Port,false,command.ToArray(),route.Kind,route.IPv6);
   start.WorkingDirectory=Path.GetDirectoryName(exe);
   return start;
  }
  static int ListVpns(){
   var book=VpnBook.Open();
   if(book.Saved.Count==0){Console.WriteLine("没有已收藏的本机出口。请在「本机 VPN」中验证并收藏。");return 0;}
   foreach(var v in book.Saved){
    bool ready=true;
    try{Catalog.VerifyLocal(v,new Engine());}catch{ready=false;}
    Console.WriteLine("{0}  {1}  {2}  {3}",v.Id,v.Name,v.Kind=="direct"?"VPN 网卡":LocalProxy.UriFor(v),ready?"已发现":"未连接或来源已变化");
   }
   return 0;
  }
  // Quote for CreateProcess / the Windows C runtime. Never concatenate user
  // arguments into PowerShell source or a cmd /c command string.
  internal static string Quote(string value){
   var b=new StringBuilder("\"");int slashes=0;
   foreach(char c in value){
    if(c=='\\'){slashes++;continue;}
    b.Append('\\',c=='"'?2*slashes+1:slashes);b.Append(c);slashes=0;
   }
   return b.Append('\\',slashes*2).Append('"').ToString();
  }
  [DllImport("kernel32.dll")]static extern bool AttachConsole(uint id);
  internal static int Execute(string[] args){
   bool run=args[0]=="--run",cmd=false,launch=args[0]=="--launch",check=args[0]=="--check-app";
   bool output=run||check||args[0]=="--list-vpns"||args[0]=="--list-apps";
   bool independent=launch||check||args[0]=="--list-apps";
   if(output)AttachConsole(0xffffffff);
   try{
    if(args[0]=="--list-vpns"){Util.Require(args.Length==1,"用法  --list-vpns");return ListVpns();}
    if(args[0]=="--list-apps"){
     Util.Require(args.Length==1,"用法  --list-apps");
     return IndependentRunner.List();
    }
    int i=1;string app="",localApp="",binding="",savedHash="";LocalRoute vpn=null;
    while(i<args.Length){
     if(args[i]=="--app"||args[i]=="--local-app"||args[i]=="--vpn"||args[i]=="--proxy"||args[i]=="--adapter"){
      Util.Require(app==""&&localApp==""&&vpn==null&&i+1<args.Length&&!String.IsNullOrWhiteSpace(args[i+1])&&args[i+1]!="--","请在 --app、--local-app、--vpn 或 --proxy 中选一项并提供参数。");
      independent=args[i]!="--app";
      if(args[i]=="--app")app=args[i+1];
      else if(args[i]=="--local-app"){localApp=args[i+1];independent=true;}
      else if(args[i]=="--adapter"){
       var item=VpnDiscovery.Adapters("").SingleOrDefault(x=>x.Binding==args[i+1]);
       Util.Require(item!=null,"网卡已断开，请重新选择。");vpn=item.Create("direct");
      }
      else vpn=args[i]=="--vpn"?VpnBook.Open().Find(args[i+1]):LocalProxy.Parse(args[i+1]);
      i+=2;
     }
     else if(args[i]=="--binding"&&vpn!=null&&binding==""&&i+1<args.Length){
      binding=args[i+1];i+=2;
      Util.Require(System.Text.RegularExpressions.Regex.IsMatch(binding,@"\A[A-F0-9]{64}\z"),"无效的出口标识。");
     }
     else if(args[i]=="--saved-hash"&&localApp!=""&&savedHash==""&&i+1<args.Length){
      savedHash=args[i+1];i+=2;
      Util.Require(savedHash.Length==64,"无效的分流记录标识。");
     }
     else if(!run&&args[i]=="--cmd"){cmd=true;i++;}
     else if(args[i]=="--"){i++;break;}
     else break;
    }
    Util.Require(run?i<args.Length&&!args[i].StartsWith("--"):launch&&vpn!=null?i+1==args.Length:i==args.Length,"用法  --terminal [--cmd] [--local-app 应用名]  或  --run [--local-app 应用名 | --app 应用名 | --vpn 收藏名 | --proxy 本机地址] -- 程序 [参数]");
    if(launch||check)Util.Require(!cmd&&(localApp!=""||vpn!=null),"请用 --local-app 指定独立分流应用，或指定本机 VPN。");
    if(localApp!=""||vpn!=null){
     independent=true;
     if(vpn!=null){
      if(binding!=""){Util.Require(vpn.Binding==""||vpn.Binding==binding,"选定出口已更改，请刷新。");vpn.Binding=binding;}
      var verified=Catalog.VerifyLocal(vpn,new Engine());
      vpn.Binding=verified.Binding;if(vpn.Name=="")vpn.Name=verified.Create(vpn.Kind).Name;
     }
     var chosen=localApp!=""?IndependentBook.Open().Find(localApp):new IndependentApp{Name=vpn.Name,Route=vpn};
     Util.Require(savedHash==""||savedHash==Util.Hash(Util.J(chosen)),"分流已在其他窗口更新，请刷新后再启动。");
     if(launch&&vpn!=null)chosen.Path=Catalog.LaunchPath(args[i]);
     return IndependentRunner.Execute(chosen,launch,check,cmd,run?args.Skip(i).ToArray():null);
    }
    int port=CheckedPort(null,app);
    using(var p=Process.Start(Prepare(port,cmd,run?args.Skip(i).ToArray():null))){
     if(!run)return 0;
     p.WaitForExit();return p.ExitCode;
    }
   }catch(Exception ex){
    var error=ex is System.ComponentModel.Win32Exception?"找不到或无法启动命令，请指定可执行程序路径。":independent?IndependentBook.Error(ex):Util.Message(ex);
    if(output)Console.Error.WriteLine(error);else System.Windows.MessageBox.Show(error,"CX · 终端代理");
    return 1;
   }
  }
 }
}

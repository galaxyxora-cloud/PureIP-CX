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
  static string Value(string key,int port){
   Util.Require(port>0&&port<=65535,"代理端口无效。");
   return key=="NO_PROXY"?Bypass:key=="NODE_USE_ENV_PROXY"?"1":"http://127.0.0.1:"+port;
  }
  internal static string Commands(int port,bool cmd){
   return String.Join(cmd?" && ":"; ",Keys.Select(k=>cmd?"set \""+k+"="+Value(k,port)+"\"":"$env:"+k+"='"+Value(k,port)+"'"));
  }
  internal static ProcessStartInfo Prepare(int port,bool cmd,string[] command=null){
   var sys=Environment.Is64BitOperatingSystem&&!Environment.Is64BitProcess?"Sysnative":"System32";
   var exe=Util.Sys(sys+(cmd?@"\cmd.exe":@"\WindowsPowerShell\v1.0\powershell.exe"));
   var args=cmd?"/d":"-NoLogo -NoProfile";
   if(command!=null){
    Util.Require(command.Length>0&&!String.IsNullOrWhiteSpace(command[0]),"请在 --run 后提供可执行命令。");
    exe=command[0];args=String.Join(" ",command.Skip(1).Select(Quote));
   }
   var start=new ProcessStartInfo(exe,args){UseShellExecute=false};
   foreach(string k in Keys)start.EnvironmentVariables[k]=Value(k,port);
   return start;
  }
  // Quote for CreateProcess / the Windows C runtime. Never concatenate user
  // arguments into PowerShell source or a cmd /c command string.
  static string Quote(string value){
   var b=new StringBuilder("\"");int slashes=0;
   foreach(char c in value){
    if(c=='\\'){slashes++;continue;}
    b.Append('\\',c=='"'?2*slashes+1:slashes);b.Append(c);slashes=0;
   }
   return b.Append('\\',slashes*2).Append('"').ToString();
  }
  [DllImport("kernel32.dll")]static extern bool AttachConsole(uint id);
  internal static int Execute(string[] args){
   bool run=args[0]=="--run",cmd=false;
   if(run)AttachConsole(0xffffffff);
   try{
    int i=1;string app="";
    while(i<args.Length){
     if(args[i]=="--app"&&i+1<args.Length){app=args[i+1];Util.Require(!String.IsNullOrWhiteSpace(app),"请指定有效的应用名称或 ID。");i+=2;}
     else if(!run&&args[i]=="--cmd"){cmd=true;i++;}
     else if(args[i]=="--"){i++;break;}
     else break;
    }
    Util.Require(run?i<args.Length&&args[i]!="--app":i==args.Length,"用法  --terminal [--cmd] [--app 应用名]  或  --run [--app 应用名] -- 程序 [参数]");
    int port=CheckedPort(null,app);
    using(var p=Process.Start(Prepare(port,cmd,run?args.Skip(i).ToArray():null))){
     if(!run)return 0;
     p.WaitForExit();return p.ExitCode;
    }
   }catch(Exception ex){
    var error=ex is System.ComponentModel.Win32Exception?"找不到或无法启动命令，请指定可执行程序路径。":Util.Message(ex);
    if(run)Console.Error.WriteLine(error);else System.Windows.MessageBox.Show(error,"CX · 终端代理");
    return 1;
   }
  }
 }
}

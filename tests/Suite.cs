using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using PureIP;
using Map=System.Collections.Generic.Dictionary<string,object>;
partial class Suite {
 static int count;
 static void Check(bool ok,string label){if(!ok)throw new Exception("Test failed: "+label);count++;}
 static void Reject(Action action,string label){bool rejected=false;try{action();}catch(InvalidOperationException){rejected=true;}Check(rejected,label);}
 static void Unit(){
  var e=new Engine{Main="默认组",Mode="rule",Port=7897,Ports=new List<int>{7897},Device="Meta"};
  e.Exits.Add(e.Main,new Exit{Name=e.Main,IsGroup=true,Type="Selector"});
  var a=new ProgramRule{Id="chrome",Path="",Name="Google Chrome",Preset="chrome",Children=true,Mode="smart"};
  var b=new ProgramRule{Path=@"D:\Program Files (x86)\My Test\App.exe",Name="Demo",Children=true};
  Check(!a.Contains(@"C:\Test\CHROME.EXE")&&!a.Contains(@"C:\Test\evilchrome.exe")&&a.Contains(@"C:\Program Files\Google\Chrome\Application\CHROME.EXE"),"Chrome fallback restricted");
  Check(a.Contains(@"C:\Program Files\Google\Chrome\Application\123\helper.exe"),"Chrome versioned helpers");
  Check(b.Contains(@"D:\Program Files (x86)\My Test\Bin\test.exe")&&!b.Contains(@"D:\Program Files (x86)\My Tester\test.exe"),"folder containment");
  b.Children=false;Check(!b.Contains(@"D:\Program Files (x86)\My Test\Bin\test.exe")&&b.Contains(b.Path),"exact EXE");
  var p=new Plan{Programs=new List<ProgramRule>{a,b}};
  var l=Compiler.Build(p,e,false);
  Check(l.Rules.Count==5&&l.Rules.Any(z=>z.Contains("GEOSITE,cn")),"modes");
  Check(!l.Rules.Any(z=>z.StartsWith("MATCH,")),"keep original rules");
  p.Scope="all";Check(Compiler.Build(p,e,false).Rules.Last()=="MATCH,默认组","smart others");
  p.Scope="list";Check(Compiler.Build(p,e,false).Rules.Last()=="MATCH,DIRECT","whitelist");
  p.Scope="keep";
  b.Mode="direct";Check(Compiler.Build(p,e,false).Rules.First().EndsWith(",DIRECT"),"direct");b.Mode="full";
  b.Target="node:gone";Reject(()=>Compiler.Build(p,e,false),"absent node");b.Target="default";
  var v=new LocalRoute{Name="test",Port=7897};
  p.Locals.Add(v);Reject(()=>Compiler.Build(p,e,false),"loop");
  v.Port=18099;b.Target=v.Key();var next=Compiler.Build(p,e,false);
  Check(next.Proxies.Count==1&&next.Rules.Any(r=>r.Contains("NETWORK,UDP")&&r.EndsWith(",REJECT")),"TCP-only must not leak UDP");
  v.Kind="direct";v.Adapter="Meta";Reject(()=>Compiler.Build(p,e,false),"tun loop");
  v.Kind="http";p.Domains.Add(new DomainRule{Host="example.net",Dns="1.1.1.1",Target="direct"});
  var x=Compiler.Build(p,e,false);
  Check(x.Rules[0]=="DOMAIN-SUFFIX,example.net,DIRECT","domain priority");
  Check(x.Dns.ContainsKey("+.example.net"),"dns key");
  Reject(()=>Util.Domain("example.com,REJECT"),"domain injection");
  Reject(()=>Compiler.DnsValue("https://user:pass@site.com/query"),"dns credentials");
  Reject(()=>Compiler.DnsValue("http://1.2.3.4"),"dns scheme");
  var script="function main(config, name){return config;}\r\n";
  var wrap=ScriptFile.Wrap(script,new Package{Plan=p,Layer=x});string old;
  var read=ScriptFile.Unwrap(wrap,out old);Check(old==script&&Util.J(read.Plan)==Util.J(p),"script round trip");
  Reject(()=>ScriptFile.Unwrap(wrap+" ",out old),"modified script");
  Reject(()=>ScriptFile.Wrap("var q=()=>1",new Package{Plan=p,Layer=x}),"unknown JS");
  foreach(var sep in new[]{"\n","\r\n"}){
   var baseYaml=("mode: rule\ndns:\n  enable: true\n  nameserver:\n  - 127.0.0.1\nproxies:\n- name: mock\n  type: direct\nrules:\n- MATCH,DIRECT\n").Replace("\n",sep);
   var merged=new Overlay(baseYaml).Apply(new Layer(),x);
   Check(new Overlay(merged).Apply(x,new Layer())==baseYaml,"YAML roundtrip");
   Reject(()=>new Overlay(merged.Replace("example.net","other.net")).Apply(x,new Layer()),"foreign edits");
   var current=baseYaml.Replace("  enable: true","  enable: true"+sep+"  nameserver-policy:"+sep+"    +.example.net: 8.8.8.8");
   Reject(()=>new Overlay(current).Apply(new Layer(),x),"preserve conflicting policy");
  }
  Reject(()=>new Control("external-controller-pipe: x"),"pipe format");
  Reject(()=>new ProgramRule{Path=@"C:\Windows\System32\cmd.exe",Children=true}.Match(),"windows directory");
  Reject(()=>new ProgramRule{Path=@"C:\evil,domain\app.exe"}.Match(),"path injection");
  var stale=Util.Clone(e);stale.Mode="global";
  Reject(()=>Session.Verify(e,stale,new Layer(),new Layer()),"mode drift");
  Check(!Catalog.SafeFolder(@"D:\Apps\editor.exe"),"shared app folder");
  var oldPlan=Util.Read<Plan>(@"{""Version"":1,""Programs"":[{""Path"":""D:\\app\\old.exe"",""Mode"":""full""}]}");
  Check(oldPlan.Programs[0].Helpers.Count==0,"v2.0 plan upgrade");
  var legacyWrap=ScriptFile.Wrap(script,new Package{Plan=oldPlan,Layer=Compiler.Build(oldPlan,e,false)});
  Check(ScriptFile.Unwrap(legacyWrap,out old).Plan.Version==Plan.CurrentVersion&&old==script,"v1 script migration");
  oldPlan.Version=Plan.CurrentVersion+1;
  Reject(()=>Compiler.Build(oldPlan,e,false),"unknown schema cannot overwrite");
  var pin=new Exit{Name="Demo 01",Type="Socks5",Udp=false};
  e.Exits.Add(pin.Name,pin);
  var fixedApp=new ProgramRule{Name="Fixed",Path=@"D:\Apps\Editor\app.exe",Children=true,Target=pin.Key()};
  var ext=@"D:\Dedicated (x86)\helper.exe";
  fixedApp.Helpers.Add(ext);
  var pinned=new Plan{Programs=new List<ProgramRule>{fixedApp}};
  var layer=Compiler.Build(pinned,e,false);
  Check(layer.Fixed.Single()==pin.Name&&layer.Rules.Count(r=>r.EndsWith(","+pin.Name))==2,"pin + helper");
  Check(layer.Rules.Count(r=>r.Contains("NETWORK,UDP")&&r.EndsWith(",REJECT"))==2,"UDP capability");
  Check(fixedApp.Contains(ext)&&!fixedApp.Contains(@"D:\Others\helper.exe"),"external path");
  Check(Regex.IsMatch(ext,fixedApp.HelperMatch())&&!Regex.IsMatch(ext+".evil",fixedApp.HelperMatch()),"helper regex anchored");
  Check(e.Resolve("fixed:Demo 01")==pin.Name,"pinned resolution");
  pin.IsGroup=true;
  Reject(()=>Compiler.Build(pinned,e,false),"group cannot impersonate pinned node");
  Check(e.Resolve("fixed:Demo 01")=="","no group fallback");
  pin.IsGroup=false;pin.Type="Direct";
  Reject(()=>Compiler.Build(pinned,e,false),"direct proxy cannot impersonate pin");
  pin.Type="Socks5";
  fixedApp.Helpers.Add(@"D:\bin\node.exe");
  Reject(()=>Compiler.Build(pinned,e,false),"shared runtime not a helper");fixedApp.Helpers.RemoveAt(1);
  var inner=new ProgramRule{Path=@"D:\Apps\Editor\sub\x.exe",Mode="direct",Children=true};
  var innerExe=new ProgramRule{Path=@"D:\Apps\Editor\sub\only.exe",Mode="direct"};
  pinned.Programs.Add(inner);pinned.Programs.Add(innerExe);
  var index=new ProgramIndex(pinned.Programs);
  Check(index.Owner(ext)==fixedApp&&index.Owner(innerExe.Path)==innerExe&&index.Owner(@"D:\Apps\Editor\sub\y.exe")==inner,"owner priority");
  Check(Compiler.Build(pinned,e,false).Rules.First(r=>r.Contains(inner.Id)||r.Contains(fixedApp.Id+">")).Contains(inner.Id),"nested directory first");
  inner.Helpers.Add(ext);
  Reject(()=>Compiler.Build(pinned,e,false),"duplicate helper");inner.Helpers.Clear();
  inner.Helpers.Add(fixedApp.Path);
  Reject(()=>Compiler.Build(pinned,e,false),"helper is another main");
  var processes=new Dictionary<int,ProcessTree.Item>();
  var root=new ProcessTree.Item{Pid=10,Start=100};
  var mid=new ProcessTree.Item{Pid=11,Parent=10,Start=200};
  var kid=new ProcessTree.Item{Pid=12,Parent=11,Start=300};
  processes.Add(10,root);processes.Add(11,mid);processes.Add(12,kid);
  Check(ProcessTree.UnderRoot(kid,processes,it=>it==root),"descendant");
  root.Start=201;
  Check(!ProcessTree.UnderRoot(kid,processes,it=>it==root),"PID reuse");
  root.Start=100;mid.Parent=12;mid.Start=kid.Start;
  Check(!ProcessTree.UnderRoot(kid,processes,it=>it==root),"cycle protection");
  TerminalRules(e,pin,script);
  VpnTests();
  IndependentTests();
  Console.WriteLine("PASS "+count+" unit assertions");
 }
 static void TerminalRules(Engine e,Exit pin,string script){
  var a=new ProgramRule{Id="example",Name="EXE",Path=@"D:\Demo\App.exe",Mode="rules",TerminalPort=16789};
  a.Sites.Add(new AppSite{Host="example.com",Target=pin.Key()});
  a.Sites.Add(new AppSite{Host="api.example.com",Target="reject",Suffix=false});
  var p=new Plan();p.Programs.Add(a);
  var layer=Compiler.Build(p,e,false);
  Check(layer.Listeners.Count==1&&layer.Listeners[0].S("listen")=="127.0.0.1"&&layer.Preview().Contains("listeners:"),"loopback listener preview");
  Check(layer.Rules[1]=="AND,((IN-NAME,PureIP-CLI-example),(DOMAIN,api.example.com)),REJECT","named terminal first, longest domain first");
  Check(layer.Rules[2].Contains("NETWORK,UDP")&&layer.Rules[3].EndsWith(",Demo 01"),"site uses UDP protection");
  Check(layer.Rules.Last().StartsWith("PROCESS-PATH-REGEX,")&&layer.Rules.Last().EndsWith(",DIRECT"),"unmatched sites direct");
  Check(layer.Rules.Any(r=>r.StartsWith("AND,((PROCESS-PATH-REGEX,")&&r.Contains("DOMAIN-SUFFIX,example.com")&&r.EndsWith(",Demo 01")),"EXE AND site");
  Check(layer.Fixed.Single()==pin.Name&&p.Uses(pin.Key()),"site pin guarded");
  var scoped=Util.Clone(p);scoped.Programs[0].Fallback=pin.Key();
  scoped.Programs.Add(new ProgramRule{Id="example2",Name="Other",Path=@"D:\Demo\Other.exe",TerminalPort=16790,Mode="direct"});
  scoped.Domains.Add(new DomainRule{Host="unrelated.invalid",Target="direct"});
  var subset=Compiler.Build(scoped,e,false).ForApp(scoped.Programs[0]);
  Check(subset.Rules.Last().EndsWith(",Demo 01")&&subset.Rules.Contains("IN-NAME,PureIP-CLI-example,Demo 01"),"app and terminal fallback route");
  Check(subset.Listeners.Count==1&&!subset.Preview().Contains("example2")&&!subset.Preview().Contains("unrelated.invalid"),"app YAML selection omits other app, terminal and global rule");
  var noTerm=Util.Clone(p);noTerm.Programs[0].TerminalPort=0;
  Check(Compiler.Build(noTerm,e,false).Listeners.Count==0,"no default listener");
  foreach(int port in new[]{-1,80,65536,e.Port}){
   var collision=Util.Clone(p);collision.Programs[0].TerminalPort=port;
   Reject(()=>Compiler.Build(collision,e,false),"port "+port);
  }
  p.Locals.Add(new LocalRoute{Port=a.TerminalPort,Name="local"});
  Reject(()=>Compiler.Build(p,e,false),"no terminal loop into local VPN");p.Locals.Clear();
  p.Programs.Add(new ProgramRule{TerminalPort=a.TerminalPort,Path=@"D:\Demo\Other.exe"});
  Reject(()=>Compiler.Build(p,e,false),"no shared terminal ports");p.Programs.RemoveAt(1);
  var duplicate=Util.Clone(a.Sites[0]);a.Sites.Add(duplicate);
  Reject(()=>Compiler.Build(p,e,false),"duplicate app domain");a.Sites.Remove(duplicate);
  var bad=Util.Clone(p);bad.Programs[0].Sites.Clear();
  Reject(()=>Compiler.Build(bad,e,false),"empty site mode");
  string original;
  var legacy=Util.Read<Plan>(@"{""Version"":2,""Programs"":[{""Path"":""D:\\demo\\old.exe""}]}");
  var old=ScriptFile.Unwrap(ScriptFile.Wrap(script,new Package{Plan=legacy,Layer=Compiler.Build(legacy,e,false)}),out original);
  Check(old.Plan.Version==Plan.CurrentVersion&&old.Plan.Programs.Single().Sites.Count==0&&old.Plan.Programs.Single().TerminalPort==0,"v2 compatible");
  foreach(string header in new[]{"","listeners: []\n","listeners:\n","listeners:  \n  # reserved\n\n",
   "listeners:\n  - name: user\n    type: http\n    port: 13333\n","listeners:\n  # keep\n  - name: user\n    type: http\n    port: 13333\n"}){
   var yaml=("mode: rule\n"+header+"rules:\n- MATCH,DIRECT\n").Replace("\n","\r\n");
   var one=Compiler.Build(p,e,false);
   var next=new Overlay(yaml).Apply(new Layer(),one);
   if(header.Contains("  - name: user"))Check(next.Contains("listeners:\r\n  - {"),"match existing list indentation");
   var two=Compiler.Build(p,e,false);
   var again=new Overlay(next).Apply(one,two);
   Check(next==again,"terminal overlay idempotent");
   Check(new Overlay(again).Apply(two,new Layer())==yaml,"terminal restore exact");
   Reject(()=>new Overlay(next.Replace("127.0.0.1","0.0.0.0")).Apply(one,new Layer()),"foreign listener change");
   var block=next.Replace(Util.J(a.Listener()),"name: "+a.Inbound()+"\r\n  type: http\r\n  listen: 127.0.0.1\r\n  port: 16789");
   if(header=="")Check(new Overlay(block).Apply(one,new Layer())==yaml,"Verge block serialization");
  }
  Reject(()=>new Overlay("listeners:\n- name: user\n  port: 16789\nrules:\n- MATCH,DIRECT\n").Apply(new Layer(),layer),"existing port conflict");
  Reject(()=>new Overlay("listeners: [custom]\nrules:\n- MATCH,DIRECT\n").Apply(new Layer(),layer),"unknown shape");
  Reject(()=>new Overlay("listeners:\n  name: user\nrules:\n- MATCH,DIRECT\n").Apply(new Layer(),layer),"listener mapping is not a list");
  var previous=Environment.GetEnvironmentVariable("HTTP_PROXY");
  var start=Terminal.Prepare(16789,false);
  Check(!start.UseShellExecute&&start.EnvironmentVariables["HTTP_PROXY"]=="http://127.0.0.1:16789"&&start.EnvironmentVariables["HTTPS_PROXY"]==start.EnvironmentVariables["ALL_PROXY"],"child scope");
  Check(start.EnvironmentVariables["NO_PROXY"].Contains("localhost")&&start.EnvironmentVariables["NODE_USE_ENV_PROXY"]=="1"&&Environment.GetEnvironmentVariable("HTTP_PROXY")==previous,"keep host proxy");
  Check(Terminal.Commands(16789,false).Contains("$env:HTTPS_PROXY=")&&Terminal.Commands(16789,true).StartsWith("set \"HTTP_PROXY="),"shell syntax");
  Check(Terminal.Shared(new Engine{HttpPort=8765})==8765,"HTTP fallback");
  Reject(()=>Terminal.Commands(0,true),"no invalid command");
 }
 static void Integration(string[] args){
  string root=Path.GetFullPath(args[0]);
  if(!File.Exists(Path.Combine(root,".isolated"))||!root.StartsWith(Path.GetFullPath("build")+Path.DirectorySeparatorChar,StringComparison.OrdinalIgnoreCase))throw new Exception("isolated fixture required");
  Profile.DirectoryPath=root;Util.Root=Path.Combine(root,"state");
  var s=Session.Open();var e=s.Engine;
  var a=new ProgramRule{Name="App",Path=Path.Combine(root,@"App (x86)\Demo.exe"),Children=true,Target="node:策略 A"};
  var b=new ProgramRule{Name="Other",Path=Path.Combine(root,@"Other\Other.exe"),Target="node:策略 B"};
  var v=new LocalRoute{Kind="http",Port=Int32.Parse(args[2]),Name="local http"};
  var p=new Plan{Programs=new List<ProgramRule>{a,b},Locals=new List<LocalRoute>{v}};
  p.Domains.Add(new DomainRule{Host="test.invalid",Target="node:策略 B",Dns="https://1.1.1.1/dns-query",DnsViaRoute=true});
  switch(args[1]){
   case "first":break;
   case "terminal":
    a.Id="dedicated";a.Target="fixed:beta";a.TerminalPort=Terminal.Allocate(p,e);
    b.Target="fixed:alpha";break;
   case "terminal-fallback":
   case "terminal-sites":
    a.Id="dedicated";a.TerminalPort=s.Existing.Plan.Programs.First().TerminalPort;
    a.Mode="rules";
    a.Sites.Add(new AppSite{Host="app.invalid",Target="fixed:alpha"});
    a.Sites.Add(new AppSite{Host="one.app.invalid",Suffix=false,Target="fixed:beta"});
    if(args[1]=="terminal-fallback")a.Fallback="fixed:beta";
    b.Target="fixed:beta";break;
   case "command":{
    int shared=Terminal.CheckedPort(s,""),port=Terminal.CheckedPort(s,"dedicated");
    Check(shared==e.Port&&port!=shared&&port==Terminal.CheckedPort(s,"App"),"match by ID and name");
    Reject(()=>Terminal.CheckedPort(s,"unknown"),"missing app cannot silently use global");
    var start=Terminal.Prepare(port,false,new[]{b.Path,"env","one.app.invalid:443","beta","a b","c\"d","","e\\","& %PATH% | < >"});
    start.CreateNoWindow=true;
    using(var cmd=System.Diagnostics.Process.Start(start)){Check(cmd.WaitForExit(12000)&&cmd.ExitCode==0,"scoped child command");}
    var common=Terminal.Prepare(shared,false,new[]{b.Path,"env","sub.app.invalid:443","beta"});
    common.CreateNoWindow=true;
    using(var cmd=System.Diagnostics.Process.Start(common)){Check(cmd.WaitForExit(12000)&&cmd.ExitCode==0,"shared command uses EXE rule");}
    Check(Terminal.Execute(new[]{"--run","--app","dedicated","--",b.Path,"env","sub.app.invalid:443","alpha"})==0,"--run routes selected app");
    Check(Terminal.Execute(new[]{"--run","--",b.Path})==10,"--run returns child exit status");
    var sys=Environment.Is64BitOperatingSystem&&!Environment.Is64BitProcess?"Sysnative":"System32";
    var curl=Terminal.Prepare(port,false,new[]{Util.Sys(sys+@"\curl.exe"),"--disable","--silent","--show-error","--proxytunnel","--max-time","5","http://one.app.invalid/"});
    curl.RedirectStandardOutput=true;curl.CreateNoWindow=true;
    using(var c=System.Diagnostics.Process.Start(curl)){
     string response=c.StandardOutput.ReadToEnd();
     Check(c.WaitForExit(8000)&&c.ExitCode==0&&response=="beta","real curl follows app domain");
    }
    Console.WriteLine("PASS --run exit code and real Windows curl.exe through a scoped HTTP proxy");
    Console.WriteLine("PASS checked PID, names, scoped environment and argument escaping");return;
   }
   case "conflict":{
    a.TerminalPort=Int32.Parse(args[3]);
    var raw=Profile.Text(s.Profile.Config);
    Reject(()=>s.Save(p),"port occupied");Check(raw==Profile.Text(s.Profile.Config),"port conflict leaves config intact");
    Console.WriteLine("PASS port conflict rejected before write");return;
   }
   case "fixed":
    a.Target="fixed:beta";
    a.Helpers.Add(Path.Combine(root,@"Tools\worker.exe"));
    b.Target="node:策略 A";
    break;
   case "inspect":
    var found=ProcessTree.Inspect(a);
    Console.WriteLine("Snapshot "+String.Join(", ",found.Select(x=>Path.GetFileName(x.Key)+" × "+x.Value)));
    Check(found.Where(x=>Catalog.HelperAllowed(x.Key)).Sum(x=>x.Value)==2&&found.ContainsKey(Path.Combine(root,@"App (x86)\resources\child.exe"))&&
     found.ContainsKey(Path.Combine(root,@"Tools\worker.exe")),"real child and grandchild");
    Check(found.Keys.Where(k=>Util.Same(Path.GetFileName(k),"conhost.exe")).All(k=>!a.Contains(k)&&!Catalog.HelperAllowed(k)),"console hosts remain excluded");
    Console.WriteLine("PASS Windows process snapshot finds child, external grandchild and excludes shared hosts");return;
   case "override":
    a.Target="fixed:beta";
    p.Programs.Add(new ProgramRule{Name="Child",Path=Path.Combine(root,@"App (x86)\resources\child.exe"),Target="fixed:alpha"});
    break;
   case "local":
    Check(Catalog.Test(v,e,true).StartsWith("HTTP"),"HTTP handshake");
    string owner=Catalog.ListenerOwner(v.Port);
    Check(owner.EndsWith("node.exe",StringComparison.OrdinalIgnoreCase),"owner");
    a.Target=v.Key();
    var self=Util.Clone(p);self.Programs[0].Path=owner;self.Programs[0].Children=false;
    Reject(()=>Compiler.Build(self,e,true),"route loop");
    var global=Util.Clone(p);global.Scope="all";global.Default=v.Key();
    Reject(()=>Compiler.Build(global,e,true),"shared process");
    Console.WriteLine("PASS shared runtime + self-loop blocked");break;
   case "socks":
    v.Kind="socks5";v.Port=Int32.Parse(args[3]);a.Target=v.Key();
    Check(Catalog.Test(v,e,true).StartsWith("SOCKS5"),"SOCKS handshake");break;
   case "smart":a.Mode="smart";p.Scope="all";p.Default="node:策略 A";break;
   case "list":p.Scope="list";break;
   case "original":p=new Plan();break;
   case "locked":
    int historyBefore=s.History().Length;
    var oldRuntime=Profile.Text(s.Profile.Config);var oldScript=Profile.Text(s.Profile.Script);
    string oldRules=String.Join("\n",s.Engine.Rules.Select(r=>r.S("payload")+r.S("proxy")));
    using(var locked=new FileStream(s.Profile.Script,FileMode.Open,FileAccess.Read,FileShare.Read)){
     bool recovered=false;
     try{s.Save(p);}catch(InvalidOperationException ex){recovered=ex.Message.Contains("已保留原配置");}
     Check(recovered,"rollback after blocked script write");
    }
    var current=Session.Open();
    Check(s.History().Length==historyBefore,"failure must not create false history");
    Check(oldRuntime==Profile.Text(s.Profile.Config)&&oldScript==Profile.Text(s.Profile.Script),"rollback files");
    Check(oldRules==String.Join("\n",current.Engine.Rules.Select(r=>r.S("payload")+r.S("proxy"))),"rollback engine");
    Console.WriteLine("PASS locked script after reload -> previous disk and runtime restored");return;
   case "rollback":
    var same=Profile.Text(s.Profile.Config);var js=Profile.Text(s.Profile.Script);
    var fail=Util.Clone(p);fail.Domains[0].Target="node:absent";
    Reject(()=>s.Save(fail),"missing node");
    Check(same==Profile.Text(s.Profile.Config)&&js==Profile.Text(s.Profile.Script),"no changes on error");
    Console.WriteLine("PASS missing node does not mutate fixture");return;
   default:throw new Exception("mode");
  }
  s.Save(p);var after=Session.Open();
  Check(after.History().Length>0,"history");
  Check((after.Existing==null&&p.Empty())||Util.J(after.Existing.Plan)==Util.J(p),"reread");
  Console.WriteLine("PASS "+args[1]+" ruleCount="+after.Engine.Rules.Count+" history="+after.History().Length);
 }
 static int Main(string[] args){
  Console.OutputEncoding=Encoding.UTF8;
  try{if(args.Length>0&&args[0]=="vpn")VpnIntegration(args);else if(args.Length>0)Integration(args);else Unit();return 0;}catch(Exception e){Console.WriteLine(e.ToString());return 1;}
 }
}

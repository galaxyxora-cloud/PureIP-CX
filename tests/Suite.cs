using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Text.RegularExpressions;
using PureIP;
using Map=System.Collections.Generic.Dictionary<string,object>;
class Suite {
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
  Check(ScriptFile.Unwrap(legacyWrap,out old).Plan.Version==2&&old==script,"v1 to v2 script migration");
  oldPlan.Version=3;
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
  Console.WriteLine("PASS "+count+" unit assertions");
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
  p.Domains.Add(new DomainRule{Host="test.invalid",Target="node:策略 B",Dns="1.1.1.1"});
  switch(args[1]){
   case "first":break;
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
  try{if(args.Length>0)Integration(args);else Unit();return 0;}catch(Exception e){Console.WriteLine(e.ToString());return 1;}
 }
}

using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Diagnostics;
using PureIP;
class Probe {
 static int Main(string[] args){
  try{
   Console.OutputEncoding=Encoding.UTF8;
   if(args.Length>0)Profile.DirectoryPath=Path.GetFullPath(args[0]);
   var sw=Stopwatch.StartNew();var s=Session.Open();var e=s.Engine;
   Console.WriteLine("connected {0} {1} tun={2} port={3}, choices={4} rules={5} ({6}ms)",e.Version,e.Mode,e.Tun,e.Port,e.Exits.Count,e.Rules.Count,sw.ElapsedMilliseconds);
   if(Terminal.Shared(e)>0){
    Util.Require(Terminal.CheckedPort(s,"")==Terminal.Shared(e),"mixed port process ownership");
    Console.WriteLine("PASS read-only matching controller and HTTP listener PID");
   }
   var raw=Profile.Text(s.Profile.Config);
   Session.CheckLive(e,raw);
   var p=Plan.Initial();
   foreach(var a in p.Programs){
    var tree=ProcessTree.Inspect(a);
    Console.WriteLine(a.Name+" matches="+e.Flows.Count(f=>a.Contains(f.Path))+" descendants="+tree.Values.Sum()+" covered="+tree.Where(x=>a.Contains(x.Key)).Sum(x=>x.Value)+" sharedSkipped="+tree.Where(x=>!a.Contains(x.Key)&&!Catalog.HelperAllowed(x.Key)).Sum(x=>x.Value));
   }
   var l=Compiler.Build(p,e,true);
   string updated=new Overlay(raw).Apply(new Layer(),l);
   Util.Require(new Overlay(updated).Apply(l,new Layer())==raw,"overlay not reversible");
   string original=Profile.Text(s.Profile.Script),restored;
   ScriptFile.Unwrap(original,out restored);original=restored;
   var script=ScriptFile.Wrap(original,new Package{Plan=p,Layer=l});
   var decoded=ScriptFile.Unwrap(script,out restored);
   Util.Require(original==restored&&Util.J(decoded.Plan)==Util.J(p),"script restore failed");
   Console.WriteLine("reversible overlay OK; preview rules="+l.Rules.Count);
   sw.Restart();var apps=Catalog.Scan();Console.WriteLine("apps {0}, system {1}, scan {2}ms",apps.Count,apps.Count(a=>a.SystemApp),sw.ElapsedMilliseconds);
   sw.Restart();
   var local=VpnDiscovery.Read(e,Catalog.RunningPaths(),new int[0]);
   Util.Require(!local.Items.Any(i=>i.IsAdapter?Util.Same(i.Adapter,e.Device):i.Pid==e.ServerPid||e.Ports.Contains(i.Port)),"Current controller cannot become its own route");
   Util.Require(local.Warnings.Count==0,"Passive discovery warnings");
   Console.WriteLine("PASS Windows discovery in {0}ms, suggested ports={1}, VPN adapters={2}, current core excluded",sw.ElapsedMilliseconds,local.Suggested.Count(x=>!x.IsAdapter),local.Items.Count(x=>x.IsAdapter));
   return 0;
  }catch(Exception e){Console.WriteLine(e.GetType()+" "+Util.Message(e)+" "+e.StackTrace);return 1;}
 }
}

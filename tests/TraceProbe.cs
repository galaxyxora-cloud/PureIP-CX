using System;
using System.IO;
using System.Text;
using System.Linq;
using System.Diagnostics;
using System.Collections.Generic;
namespace PureIP {
 internal static class TraceProbe {
  static int Main(string[] args){
   Console.OutputEncoding=Encoding.UTF8;
   try{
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
    if(args.Contains("live")){
     var clock=Stopwatch.StartNew();
     var r=ExitTest.Verify(s,new Plan(),"follow",name);
     Console.WriteLine("Verified exit through matched proxy: region="+r.Country+" IP parsed="+(r.Ip!="")+" time="+clock.ElapsedMilliseconds+" ms");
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

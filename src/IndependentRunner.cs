using System;
using System.IO;
using System.Linq;
using System.Diagnostics;
using System.Reflection;

namespace PureIP {
 internal static class IndependentRunner {
  internal static int List(){
   var entries=IndependentBook.Open().Apps;
   if(entries.Count==0)Console.WriteLine("还没有独立分流应用，请先从「独立分流」添加。");
   foreach(var app in entries){
    bool ready=true;
    try{foreach(var route in app.Providers())Catalog.VerifyLocal(route,new Engine());}catch{ready=false;}
    Console.WriteLine("{0}  {1}  {2}  {3} 条域名  {4}",app.Id,app.Name,app.Route.Name,app.Sites.Count,ready?"本机已发现":"请检查 VPN");
   }
   return 0;
  }
  internal static void CanLaunch(IndependentApp app){
   Util.Require(Util.Same(app.Path,Catalog.LaunchPath(app.Path))&&!Util.Same(app.Path,Assembly.GetEntryAssembly().Location),"应用位置已变化，请重新选择。");
   Util.Require(!Catalog.RunningPaths().Contains(app.Path),"请先完全退出已有实例，再通过独立分流启动。");
  }
  internal static int Execute(IndependentApp app,bool launch,bool check,bool cmd,string[] command){
   if(app.Path!="")app.Validate();
   if(launch)CanLaunch(app);
   if(check){
    foreach(var route in app.Providers())using(var path=new VerifiedPath(route,null,app.Expected(route))){
     path.Prove();
     Console.WriteLine("{0}  {1}  {2}  Cloudflare DoH 通过",route.Name,path.Witness.Country,path.Witness.Ip);
    }
    return 0;
   }
   using(var relay=new AppRelay(app)){
    if(launch)CanLaunch(app);
    var local=new LocalRoute{Kind="http",Port=relay.Port};
    if(command!=null&&Terminal.Browser(command[0])){
     Util.Require(!command.Skip(1).Any(x=>System.Text.RegularExpressions.Regex.IsMatch(x,@"(?i)^--(?:no-proxy-server|proxy-|host-resolver-rules|enable-quic)")),"请移除与独立分流冲突的浏览器代理参数。");
     command=command.Take(1).Concat(Terminal.BrowserArgs(local)).Concat(command.Skip(1)).ToArray();
    }
    var start=launch?Terminal.ForProgram(local,app.Path):Terminal.Prepare(relay.Port,cmd,command);
    if(!launch&&command==null)start.WorkingDirectory=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
    using(var child=Process.Start(start)){
     Util.Require(child!=null,"无法启动应用或终端。");
     try{if(!child.HasExited)relay.Start(child);}catch(InvalidOperationException){if(!child.HasExited)throw;}
     child.WaitForExit();return child.ExitCode;
    }
   }
  }
 }
}

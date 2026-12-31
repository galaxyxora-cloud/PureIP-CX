using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net.NetworkInformation;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Principal;
using System.Threading;

namespace PureIP {
 internal sealed class CaptureSession:IDisposable {
  readonly Dictionary<string,AppRelay> links=new Dictionary<string,AppRelay>();
  internal readonly string Config;
  internal CaptureSession(IndependentBook book,string dns){
   CaptureRules.Validate(book);
   var providers=CaptureRules.Providers(book);
   Util.Require(providers.ContainsKey(dns),"所选加密 DNS 出口已变化，请刷新。");
   try{
    foreach(var pair in providers){
     var v=pair.Value;
     var profile=new IndependentApp{Name=v.Name,Route=v};
     var pin=CaptureRules.Pin(book,v);
     if(pin!="")profile.Pins.Add(pair.Key,pin);
     var relay=new AppRelay(profile);
     links.Add(pair.Key,relay);
    }
    var ports=links.ToDictionary(x=>x.Key,x=>x.Value.Port);
    var nic=Catalog.VerifyLocal(providers[dns],new Engine());
    Config=Util.J(CaptureRules.Compose(book,dns,ports,nic.IsAdapter&&nic.IPv6));
   }catch{Dispose();throw;}
  }
  internal void Accept(Process child){foreach(var link in links.Values)link.Start(child);}
  internal void VerifyActive(){foreach(var link in links.Values)link.Recheck();}
  public void Dispose(){foreach(var link in links.Values)link.Dispose();}
 }
 // Invoked only on explicit request. No target application is ever launched
 // from this controller. The console shares Ctrl+C with sing-box for shutdown.
 internal static class CaptureController {
  [DllImport("kernel32.dll",SetLastError=true)]static extern bool AllocConsole();
  [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr CreateJobObject(IntPtr security,string name);
  [DllImport("kernel32.dll",SetLastError=true)]static extern bool SetInformationJobObject(IntPtr job,int type,IntPtr info,uint length);
  [DllImport("kernel32.dll",SetLastError=true)]static extern bool AssignProcessToJobObject(IntPtr job,IntPtr process);
  static bool HasAdapter(){
   return NetworkInterface.GetAllNetworkInterfaces().Any(n=>Util.Same(n.Name,CaptureRules.Device)&&n.OperationalStatus==OperationalStatus.Up);
  }
  static bool DnsReady(){
   return NetworkInterface.GetAllNetworkInterfaces().Any(n=>Util.Same(n.Name,CaptureRules.Device)&&
    n.OperationalStatus==OperationalStatus.Up&&n.GetIPProperties().DnsAddresses.Any(ip=>ip.ToString()=="172.29.254.2"||ip.ToString()=="fd9a:3891:9aca::2"));
  }
  internal static void Ready(IndependentBook book){
   string exe=Assembly.GetEntryAssembly().Location;
   var running=Catalog.RunningPaths();
   foreach(var app in book.Apps){
    Util.Require(Util.Same(Catalog.LaunchPath(app.Path),app.Path)&&!app.Covers(exe)&&!app.Covers(RouterComponent.Binary),"请检查应用路径，不能接管配置器或代理组件自身。");
    Util.Require(!running.Any(app.Covers),"请完全退出「"+app.Name+"」及其已选目录内的程序，待接管就绪后再启动。");
   }
   foreach(var route in CaptureRules.Providers(book).Values){
    var provider=Catalog.VerifyLocal(route,new Engine());
    if(!provider.IsAdapter){
     var path=Catalog.ProcessPath(provider.Pid);
     Util.Require(!book.Apps.Any(x=>x.Covers(path)),"请勿把上游 VPN 的进程或目录加入接管。");
    }
   }
   Util.Require(!HasAdapter(),"已有接管网卡，请先在原窗口停止接管。");
  }
  // JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE, so the child cannot survive a
  // controller crash with a live TUN and no verified proxy listeners.
  internal static IntPtr Guard(Process process){
   IntPtr job=CreateJobObject(IntPtr.Zero,null);
   Util.Require(job!=IntPtr.Zero,"无法管理接管组件的生命周期。");
   int size=IntPtr.Size==8?144:112;
   IntPtr data=Marshal.AllocHGlobal(size);
   try{
    Marshal.Copy(new byte[size],0,data,size);
    Marshal.WriteInt32(data,16,0x2000);
    Util.Require(SetInformationJobObject(job,9,data,(uint)size)&&AssignProcessToJobObject(job,process.Handle),"无法将接管组件绑定到本会话，已取消。");
    return job;
   }catch{Catalog.CloseHandle(job);throw;}
   finally{Marshal.FreeHGlobal(data);}
  }
  internal static int Execute(string[] args){
   try{
    Util.Require(args.Length==3&&new WindowsPrincipal(WindowsIdentity.GetCurrent()).IsInRole(WindowsBuiltInRole.Administrator),"请从「独立分流 → 进程接管」确认并启动。");
    bool first;
    using(var mutex=new Mutex(true,@"Local\PureIP.Capture.183EF3C9",out first)){
     Util.Require(first,"进程接管已在运行，请查看原窗口。");
     var book=IndependentBook.Open();
     Util.Require(args[1]==CaptureRules.Snapshot(book),"分流记录已变化，请重新确认。");
     CaptureRules.Validate(book);
     Ready(book);
     using(RouterComponent.Lock()){
      Util.Require(AllocConsole(),"无法创建可见接管窗口。");
      Console.Title="PureIP CX  ·  进程接管";
      Console.OutputEncoding=System.Text.Encoding.UTF8;
      Console.WriteLine("正在核实公网出口、加密 DNS 和组件配置。请暂时不要启动所选应用。");
      Console.CancelKeyPress+=(s,e)=>{e.Cancel=true;};
      using(var session=new CaptureSession(book,args[2])){
       RouterComponent.Check(session.Config);
       Ready(book);
       using(var child=RouterComponent.Start(false,true)){
        IntPtr job=IntPtr.Zero;
        try{
         job=Guard(child);
         session.Accept(child);
         RouterComponent.Send(child,session.Config);
         var watch=Stopwatch.StartNew();
         while(!child.HasExited&&!DnsReady()&&watch.ElapsedMilliseconds<16000)Thread.Sleep(180);
         Util.Require(!child.HasExited&&DnsReady(),"接管网卡或 DNS 未正常启动。请检查 VPN 兼容性、路由和管理员权限。");
         session.VerifyActive();
         Util.Require(!child.HasExited&&DnsReady(),"接管期间网卡或 DNS 已变化。");
         Console.WriteLine("虚拟网卡和 DNS 已就绪，出口复核通过。请从平时的入口打开应用，核实实际出口后再使用。");
         Console.WriteLine("所有应用的系统 DNS 将通过所选线路加密。未匹配的流量走默认网络。");
         Console.WriteLine("先退出所选应用，再在此窗口按 Ctrl+C 结束接管。请勿直接关闭此窗口。");
         child.WaitForExit();
         Util.Require(child.ExitCode==0,"接管已意外结束。请停止所选应用并核实系统网络状态。");
         return 0;
        }finally{
         if(job!=IntPtr.Zero)Catalog.CloseHandle(job);
         else try{if(!child.HasExited)child.Kill();}catch{}
        }
       }
      }
     }
    }
   }catch(Exception e){
    System.Windows.MessageBox.Show(IndependentBook.Error(e),"CX · 进程接管",System.Windows.MessageBoxButton.OK,System.Windows.MessageBoxImage.Warning);
    return 1;
   }
  }
 }
}

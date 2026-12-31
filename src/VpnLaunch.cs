using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;

namespace PureIP {
 internal partial class MainWindow {
  void PickLaunch(LocalRoute route){
   var box=Rows(64,48,-1);box.Height=Math.Min(428,Math.Max(255,Height-225));
   Put(box,Para("通过「"+route.Name+"」启动新进程。请先退出应用的已有实例。应用需要支持代理环境变量或浏览器代理参数。",13));
   var list=Stack(false);list.VerticalAlignment=VerticalAlignment.Top;var scroll=Scroll(list);Put(box,scroll,0,2);
   Action<string> render=filter=>{
    list.Children.Clear();var query=filter.Trim();
    var apps=inventory.Where(a=>a.Path!=""&&!Catalog.Blocked(a.Path)&&VpnDiscovery.Client(a.Path)==""&&
     VpnDiscovery.Identity("exe",a.Path)!=route.Binding&&(a.Name+" "+a.Path).IndexOf(query,StringComparison.OrdinalIgnoreCase)>=0)
     .OrderBy(a=>a.SystemApp).ThenByDescending(Catalog.Prominent).ThenBy(a=>a.Name).ToList();
    foreach(var item in apps.Take(50)){
     var a=item;
     var desc=(running.Contains(a.Path)?"运行中  ·  ":"")+a.Path;
     list.Children.Add(MarginOf(Choice(a.Name,desc,()=>ConfirmLaunch(route,a.Path),false,"apps"),0,3,4,2));
    }
    if(apps.Count==0)list.Children.Add(MarginOf(Para("没有匹配的应用，可点「选择 EXE」定位程序。"),0,13));
    if(apps.Count>50)list.Children.Add(MarginOf(Para("仅显示前 50 项，可搜索更多应用。"),0,10));
    scroll.ScrollToTop();
   };
   TextBox search;Put(box,SearchBox("搜索要启动的应用","",render,out search),0,1);render("");
   var file=Btn("选择 EXE",()=>{
    var picker=new OpenFileDialog{Title="选择要通过代理启动的应用",Filter="应用程序 (*.exe)|*.exe",CheckFileExists=true,Multiselect=false};
    if(picker.ShowDialog(this)==true)ConfirmLaunch(route,picker.FileName);
   },"plus");
   Dialog("通过本机代理启动",box,file,null,565,()=>VpnDetails(route),false);
  }
  void ConfirmLaunch(LocalRoute route,string path){
   path=Catalog.LaunchPath(path);
   var start=Terminal.ForProgram(route,path);
   var pane=Stack(false,Txt(Path.GetFileName(path),15,skin.Ink,true),MarginOf(Para(path,12.5),0,5));
   pane.Children.Add(Label("本次启动使用"));
   pane.Children.Add(Para(route.Name+"  ·  "+LocalProxy.UriFor(route),13,skin.Accent));
   pane.Children.Add(MarginOf(Para(start.Arguments.Length>0?"将为浏览器传入代理启动参数。已运行的实例可能忽略此参数，请先完全退出。":"启动时会设置代理环境变量。忽略代理变量的应用仍可能直接联网，本功能无法强制接管流量。",13,skin.Warm),0,12));
   Dialog("确认启动应用",pane,null,Btn("启动",()=>{
    Util.Require(!testMode,"预览模式不会启动应用。");
    var current=engine;
    WorkOnVpn("准备启动","正在核对代理来源与进程状态…",()=>{
     Catalog.Test(route,current,true);
     Util.Require(Util.Same(path,Catalog.LaunchPath(path)),"应用路径已变化，请重新选择。");
     Util.Require(!Catalog.RunningPaths().Contains(path),"请先退出这个应用的已有实例，再重新启动。");
     return start;
    },checkedStart=>{using(Process.Start(checkedStart)){}Flash("已向新进程传入代理设置，请在应用中确认是否生效。");},()=>PickLaunch(route));
   },"arrow",true),505,()=>PickLaunch(route));
  }
  internal void LocalCheck(LocalRoute route,bool force=false){
   Util.Require(!testing&&!busy,"正在检测或加载，请稍后重试。");
   var origin=vpns.Find(route);
   string id="local-check|"+route.Binding+"|"+route.Kind+"|"+route.Address()+(origin==null?"":"|"+origin.Pid+"|"+origin.Index+"|"+origin.Address);
   Reading saved;
   if(!force&&origin!=null&&readings.TryGetValue(id,out saved)&&saved.Fresh()){ShowReading("",saved,route);return;}
   var pane=Stack(false);
   pane.Children.Add(Box(Stack(false,Txt(route.Name,14.5,skin.Ink,true),MarginOf(Txt(LocalDescription(route),13,skin.Accent),0,4)),skin.Header,12,null,13));
   if(route.Kind=="direct")pane.Children.Add(MarginOf(Para("本次连接将绑定这张网卡的 "+(origin!=null&&origin.IPv6?"IPv6":"IPv4")+" 地址和接口，域名由 Windows 系统 DNS 解析。只接入内网的 VPN 可能无法访问检测服务。",12.5,skin.Warm),0,11));
   pane.Children.Add(MarginOf(Para("「测纯净度」使用 ipnet.coffee 免费接口，限个人、测试和非商业使用。「仅查 IP」使用 Cloudflare。",13.5,skin.Ink),0,13));
   pane.Children.Add(MarginOf(Para("所选服务会看到出口 IP。不会发送应用路径或客户端名称。检测失败时不会尝试其他线路。",12.5),0,9));
   Action<bool> start=quality=>{
    Util.Require(!testMode&&!testing&&!busy,"当前不能发起检测。");
    var e=engine;var sample=Util.Clone(route);testing=true;
    var hide=Btn("后台检测",CloseDialog);hide.Tag="only";
    Dialog("检查本机出口",Para("正在通过 "+sample.Name+" 访问 "+(quality?"ipnet.coffee":"Cloudflare")+"…"),null,hide,445);
    var wait=dialog;
    BackgroundJob(()=>ExitTest.VerifyLocal(e,sample,quality),r=>{
     testing=false;Remember(id,r);
     if(dialog==wait||dialog==null)ShowReading("",r,sample);
     else Flash("检测已完成，请在「本机 VPN」重新查看出口。");
    },ex=>{
     testing=false;
     if(dialog!=wait&&dialog!=null){Flash("本机出口检测未完成。",true);return;}
     var back=Btn("重新选择",()=>LocalCheck(route));back.Tag="only";
     Dialog("未取得检测结果",Para(ex is InvalidOperationException?ex.Message:"所选出口未能完成安全连接。请检查客户端、网卡和 DNS。未更换线路。",13.5,skin.Ink),Btn("关闭",CloseDialog),back,475);
    });
   };
   Dialog("出口 IP 与纯净度",pane,Btn("仅查 IP",()=>start(false),"pin"),Btn("测纯净度",()=>start(true),"shield",true),513,()=>VpnDetails(route));
  }
 }
}

using System;
using System.IO;
using System.Diagnostics;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;

namespace PureIP {
 internal partial class MainWindow {
  internal void CaptureOptions(){CaptureOptions("");}
  void CaptureOptions(string dns){
   bool ready=testMode||File.Exists(RouterComponent.Binary);
   var list=CaptureRules.Providers(localApps);
   if(!list.ContainsKey(dns)&&list.Count>0)dns=CaptureRules.Identity(localApps.Apps[0].Route);
   var pane=Stack(false,Para("需要从原快捷方式启动，或应用忽略代理设置时，可选用 sing-box 接管。只在本次会话启用。",13.4,skin.Ink));
   var box=Cols(-1,0);
   Put(box,Stack(false,Txt("sing-box   "+RouterComponent.Version+"   /   Windows x64",14,skin.Ink,true),
    MarginOf(Txt(ready?"启动时校验官方 SHA-256":"未安装组件",12.5,ready?skin.Sub:skin.Warm),0,4)));
   Put(box,Btn(ready?"查看组件":"导入组件",()=>ImportRouter(dns),ready?"info":"plus",false,32),1);
   pane.Children.Add(MarginOf(Box(box,skin.Header,11,null,13),0,11));
   if(list.Count>0){
    pane.Children.Add(Label("系统 DNS 的共享线路"));
    pane.Children.Add(Choice(list[dns].Name,"Cloudflare DoH  ·  "+LocalDescription(list[dns]),()=>{
     var choices=Stack(false);
     foreach(var pair in list){
      var key=pair.Key;var v=pair.Value;
      choices.Children.Add(MarginOf(Choice(v.Name,LocalDescription(v),()=>CaptureOptions(key),key==dns,"shield"),0,0,5,6));
     }
     Dialog("选择共享 DNS 线路",choices,null,null,504,()=>CaptureOptions(dns));
    },false,"route"));
   }
   pane.Children.Add(Label("接管范围   ·   "+localApps.Apps.Count+" 个应用"));
   pane.Children.Add(Para(list.Count==0?"请先添加独立分流应用。":String.Join("、",localApps.Apps.Select(x=>x.Name+(x.Folder?"（含目录）":""))),13,skin.Ink));
   pane.Children.Add(MarginOf(Para("临时创建双栈虚拟网卡并更改系统路由。所选进程的 TCP 走各自线路，UDP 拦截。系统 DNS 共用上方出口，其他连接默认直连。",12.8),0,11));
   pane.Children.Add(MarginOf(Para("先退出所选应用和其他接管工具。请等控制窗口提示后再打开应用。断开时系统可能恢复原网络，结束前先退出应用，再按 Ctrl+C。",12.7,skin.Warm),0,8));
   var enable=Btn("确认并启动",()=>StartCapture(dns),"shield",true);
   enable.IsEnabled=ready&&list.Count>0;
   Dialog("进程接管",pane,Btn("使用说明",()=>CaptureHelp(dns),"info"),enable,552);
  }
  void CaptureHelp(string dns){
   var pane=Stack(false,Para("勾选目录匹配时，同目录和下级目录的所有 EXE 都会计入。共享运行时或目录外的子进程需另行添加。",13.5,skin.Ink));
   pane.Children.Add(Label("DNS 与域名分流"));
   pane.Children.Add(Para("运行期间会接管系统 53 端口的 DNS，并限制通过其他接口的普通 DNS。共享解析经所选 VPN 发送给 Cloudflare，可能影响内网域名。应用自带的加密 DNS 或绑定其他接口的流量可能不经过此入口。"));
   pane.Children.Add(Label("无法识别的请求"));
   pane.Children.Add(Para("域名例外依赖系统解析记录或可识别的 TLS / HTTP 主机名。未识别的域名使用应用默认出口。无法确认进程归属的连接使用系统默认网络，接管不等同于全机断网保护。",13,skin.Warm));
   pane.Children.Add(Label("启动与停止"));
   pane.Children.Add(Para("需管理员授权。配置修改后请重启接管。接管结束后检查原网络已恢复，勿与其他全局 TUN 并用。启动模式与专属终端可独立使用，无需开启接管。"));
   Dialog("进程接管说明",pane,null,Btn("返回",Back,null,true),532,()=>CaptureOptions(dns));
  }
  void ImportRouter(string dns){
   var pane=Stack(false,Para("可选组件由 SagerNet 发布，仅用于进程接管。导入官方 Windows x64 ZIP 或其中的 sing-box.exe。",13.4,skin.Ink));
   pane.Children.Add(MarginOf(Choice("在浏览器下载官方 ZIP",RouterComponent.FolderName+".zip",()=>{
    Util.Require(!testMode,"预览模式不会打开浏览器。");
    using(Process.Start(new ProcessStartInfo(RouterComponent.Download){UseShellExecute=true})){}
   },false,"arrow"),0,13));
   pane.Children.Add(Label("EXE 的 SHA-256"));pane.Children.Add(Para(RouterComponent.Digest,12));
   pane.Children.Add(Label("组件目录"));pane.Children.Add(Para(RouterComponent.Folder,12));
   pane.Children.Add(MarginOf(Para("只复制核对通过的程序。导入不会运行内核或安装服务。若目录中已有损坏文件，请先将其移出再导入。",12.5),0,10));
   Dialog("接管组件",pane,null,Btn("选择文件",()=>{
    var picker=new OpenFileDialog{Title="选择 sing-box 官方 ZIP 或 EXE",Filter="sing-box (*.zip;*.exe)|*.zip;*.exe",Multiselect=false};
    if(picker.ShowDialog(this)!=true)return;
    var file=picker.FileName;
    WorkOnVpn("导入接管组件","正在核对文件及 SHA-256…",()=>{RouterComponent.Import(file);return true;},ok=>CaptureOptions(dns),()=>ImportRouter(dns));
   },"plus",true),530,()=>CaptureOptions(dns));
  }
  void StartCapture(string dns){
   Util.Require(!testMode,"预览模式不会启动接管。");
   Util.Require(offline||!engine.Tun,"请在 Clash 中关闭 TUN，刷新后再启动接管。");
   CaptureRules.Validate(localApps);
   string fingerprint=CaptureRules.Snapshot(localApps);
   var data=Util.Clone(localApps);
   WorkOnVpn("检查接管条件","正在核对组件、应用进程和出口。随后 Windows 会请求管理员权限。",()=>{
    using(RouterComponent.Lock()){}
    CaptureController.Ready(data);return true;
   },ok=>{
    try{
     using(var process=Process.Start(new ProcessStartInfo(RunnerName,"--capture-session "+fingerprint+" "+dns){UseShellExecute=true,Verb="runas"}))
      Util.Require(process!=null,"接管窗口未能启动。");
     Flash("请在接管窗口确认就绪后再启动应用。");
    }catch(System.ComponentModel.Win32Exception){Flash("未启动接管，请检查管理员授权。",true);}
   },()=>CaptureOptions(dns));
  }
 }
}

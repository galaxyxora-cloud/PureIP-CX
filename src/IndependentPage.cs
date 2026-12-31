using System;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;
using System.Windows.Media;

namespace PureIP {
 internal partial class MainWindow {
  internal const int IndependentPage=7;
  const string DnsNotice="先通过选定线路向 Cloudflare 验证出口，再加密解析。服务方可见出口 IP 和查询域名。验证失败时不启动，不回退系统 DNS。";
  const string ProxyScope="适用于支持代理变量或浏览器代理参数的程序。自行联网的应用仍可能绕过，请使用进程接管。";
  void RefreshIndependent(){
   RefreshVpns(()=>{if(page==IndependentPage&&dialog==null){Draw();Flash("已刷新应用和本机出口。");}});
  }
  bool Found(LocalRoute v){
   return vpns.Find(v)!=null||controllerEntrance!=null&&controllerEntrance.Binding==v.Binding&&VpnBook.SameEndpoint(controllerEntrance,v);
  }
  internal void IndependentView(){
   Put(header,MarginOf(IconButton("refresh","刷新独立分流",RefreshIndependent,36,skin.Strong),0,0,10),1);
   Put(header,MarginOf(Btn("进程接管",CaptureOptions,"layers"),0,0,10),2);
   Put(header,Btn("添加应用",()=>PickIndependent(null,null),"plus",true),3);
   var grid=Put(body,Rows(0,-1,0));var banner=Cols(55,-1,0);
   var icon=Box(Art.Glyph("shield",skin.Accent,23),skin.Nav,13);icon.Width=41;icon.Height=41;
   Put(banner,AlignLeft(icon));
   Put(banner,Stack(false,Txt("先验证出口和加密 DNS，再启动",15.5,skin.Ink,true),
    MarginOf(Txt("使用本机 VPN，无需 Clash。应用和专属终端共用同一套规则。",12.6,skin.Sub),0,5)),1);
   Put(banner,MarginOf(Btn("保护范围",IndependentHelp,"info",false,32),9),2);
   var panel=Box(banner,skin.Header,15,skin.Line);panel.Padding=Space(17,14,15,14);
   Put(grid,MarginOf(panel,0,0,0,13));
   var list=ListBody(grid);
   if(appError!="")list.Children.Add(Para(appError,13,skin.Warm));
   else if(localApps.Apps.Count==0)Blank(list,"apps","为第一个应用选择线路","先选择应用，再指定 HTTP、SOCKS5 代理或已连接的 VPN 网卡。保存后可按域名切换线路或拦截连接。","选择应用",()=>PickIndependent(null,null));
   else{
    var heading=Cols(-1.1,-1,202);
    Put(heading,Txt("应用   "+localApps.Apps.Count,12.5,skin.Sub,true));
    Put(heading,Txt("默认出口与域名",12.5,skin.Sub,true),1);
    Put(heading,Right(Txt("启动方式",12.5,skin.Sub,true)),2);
    list.Children.Add(MarginOf(heading,6,0,9,10));list.Children.Add(Separator());
    foreach(var entry in localApps.Apps){
     var a=entry;
     var row=Cols(-1.1,-1,202);bool ok=a.Providers().All(Found);
     var app=Cols(42,-1);
     var image=Art.AppIcon(new ProgramRule{Path=a.Path,Preset=Util.Same(Path.GetFileName(a.Path),"chrome.exe")?"chrome":""},skin,29);
     Put(app,AlignLeft(image));
     var exe=Txt(Path.GetFileName(a.Path),12.1,skin.Sub);
     Put(app,Stack(false,Txt(a.Name,14,skin.Ink,true),MarginOf(exe,0,4)),1);
     var edit=ButtonOf(app,()=>EditIndependent(Util.Clone(a)),null,56,0,a.Name+" 编辑分流");edit.ToolTip=a.Path+"\n点击编辑分流";
     edit.HorizontalContentAlignment=HorizontalAlignment.Stretch;edit.Padding=Space(0,0,8);
     Put(row,edit);
     var state=ok?(a.Pins.Count>0?"锁定 "+a.Pins.Count+" 个 IP":KindName(a.Route)):"请检查 VPN";
     var caption=Stack(false,Txt(a.Route.Name,13.7,ok?skin.Accent:skin.Warm,true),
      MarginOf(Txt(state+"   ·   "+a.Sites.Count+" 条域名",12.1,ok?skin.Sub:skin.Warm),0,4));
     var details=ButtonOf(caption,()=>EditIndependent(Util.Clone(a)),null,56,0,a.Name+" 线路和域名");
     details.HorizontalContentAlignment=HorizontalAlignment.Stretch;details.Padding=Space(0,0,7);details.ToolTip=LocalDescription(a.Route);
     Put(row,details,1);
     var start=Btn("启动",()=>LaunchIndependent(a),"arrow",true,33);
     var term=Btn("终端",()=>IndependentTerminal(a,null),"terminal",false,33);
     start.Padding=term.Padding=Space(10,2,10,2);
     AutomationProperties.SetName(start,a.Name+" 启动");AutomationProperties.SetName(term,a.Name+" 终端");
     var commands=Stack(true,start,MarginOf(term,7),MarginOf(IconButton("more",a.Name+" 更多",()=>IndependentMenu(a),32),4));
     Put(row,Right(commands),2);
     list.Children.Add(MarginOf(row,6,8,5,8));list.Children.Add(Separator());
    }
   }
   var note=Cols(22,-1);Put(note,Art.Glyph("info",skin.Sub,16));
   Put(note,Para("启动模式仅代理兼容应用的请求。通过 Cloudflare 加密解析，失败时不切换线路。",12.4),1);
   Put(grid,MarginOf(note,2,12,4),0,2);
  }
  void IndependentHelp(){
   var pane=Stack(false,Para(DnsNotice,14,skin.Ink));
   pane.Children.Add(Label("如何防止连错节点"));
   pane.Children.Add(Para("从应用的「更多」里验证并锁定公网 IP。未锁定时以本次启动第一次检测到的出口为准。检测到 IP 变化会停止该线路的新连接。"));
   pane.Children.Add(Label("应用和命令行"));
   pane.Children.Add(Para("从本页启动，让新进程和子进程使用专属的本机端口。程序只绑定所选代理或网卡，未接管的请求不受控制。先退出已有实例，避免沿用旧连接。"));
   pane.Children.Add(Label("外部验证的边界"));
   pane.Children.Add(Para("验证的是 Cloudflare 看到的出口和同一条加密连接上的 DNS。它不能证明整台电脑没有其他 DNS 请求，也不能证明 VPN 对每个网站都采用相同出站。",13,skin.Warm));
   Dialog("独立分流的保护范围",pane,Btn("进程接管",CaptureOptions,"layers"),Btn("完成",CloseDialog,null,true),548);
  }
  void IndependentMenu(IndependentApp app){
   Action again=()=>IndependentMenu(app);
   var pane=Stack(false,Choice("编辑分流","设置默认出口和域名例外",()=>EditIndependent(Util.Clone(app)),false,"edit"),
    MarginOf(Choice("验证出口和 DNS",app.Pins.Count==0?"可锁定本次核实的公网 IP":"已锁定 "+app.Pins.Count+" 个出口，可重新验证或解除",()=>InspectIndependent(app),false,"shield"),0,7),
    MarginOf(Choice("命令行用法","打开专属终端或复制单次命令",()=>IndependentTerminal(app,null,false,again),false,"terminal"),0,7),
    MarginOf(Choice("创建桌面快捷方式","双击后先验证线路，再启动应用",()=>{
     Confirm("创建分流快捷方式","将在桌面新建「"+app.Name+" · CX 分流」。每次使用该应用最新保存的规则和 Cloudflare 加密 DNS，不改动原快捷方式。","创建",()=>{
      string desktop=testMode?previewDesktop:ThemeLink.Desktop;
      ThemeLink.AppShortcut(desktop,app);Flash("已创建分流快捷方式。");
     });
    },false,"laptop"),0,7),
    MarginOf(Choice("移除分流","保留应用文件和其他分流规则",()=>RemoveIndependent(app),false,"close"),0,7));
   Dialog(app.Name,pane,null,Btn("完成",CloseDialog,null,true),490);
  }
  void RemoveIndependent(IndependentApp app){
   Confirm("移除应用分流","移除「"+app.Name+"」的本机分流记录。已启动的会话将继续使用旧规则，关闭后结束。","确认移除",()=>{
    localApps.Remove(app.Id);Draw();Flash("已移除应用分流。");
   });
  }
  static string RunnerName{get{return Assembly.GetEntryAssembly().Location;}}
  static string SavedOptions(IndependentApp app){return "--local-app "+app.Id+" --saved-hash "+Util.Hash(Util.J(app));}
  string LocalOptions(LocalRoute v,bool bind){
   bool favorite=favorites.Saved.Any(x=>x.Id==v.Id&&x.Binding==v.Binding&&VpnBook.SameEndpoint(x,v));
   if(favorite&&!bind)return "--vpn "+v.Id;
   if(v.Kind=="direct")return "--adapter "+v.Binding;
   return "--proxy "+LocalProxy.UriFor(v)+" --binding "+v.Binding;
  }
  void StartIndependent(string args){
   Util.Require(!testMode,"预览模式不会启动应用或终端。");
   var start=new ProcessStartInfo(RunnerName,args){UseShellExecute=false,WorkingDirectory=Path.GetDirectoryName(RunnerName)};
   using(var process=Process.Start(start))Util.Require(process!=null,"未能启动独立分流。");
   CloseDialog();Flash("正在逐条验证出口和 DNS，通过后自动启动。");
  }
  void LaunchIndependent(IndependentApp app){
   var pane=Stack(false,Txt(app.Name,15.5,skin.Ink,true),MarginOf(Para(app.Path,12.5),0,4));
   pane.Children.Add(Label("本次使用"));
   pane.Children.Add(Para(app.Route.Name+"   ·   "+app.Sites.Count+" 条域名规则   ·   "+(app.Pins.Count==0?"会话内核对 IP":"已锁定 "+app.Pins.Count+" 个 IP"),13.5,skin.Accent));
   pane.Children.Add(MarginOf(Para(DnsNotice),0,12));
   pane.Children.Add(MarginOf(Para("请先退出已有实例。"+ProxyScope,13,skin.Warm),0,10));
   Dialog("通过独立分流启动",pane,null,Btn("验证并启动",()=>StartIndependent("--launch "+SavedOptions(app)),"arrow",true),506);
  }
  internal void IndependentTerminal(IndependentApp app,LocalRoute route,bool cmd=false,Action back=null){
   var v=app!=null?app.Route:route;
   string options=app!=null?"--local-app "+app.Id:LocalOptions(v,false);
   string binary=testMode?@"D:\Apps\纯净ip配置器\纯净ip配置器.exe":RunnerName;
   string prefix=cmd?"start \"\" /wait "+Terminal.Quote(binary):"& '"+binary.Replace("'","''")+"'";
   string example=prefix+" --run "+options+" -- curl.exe -I https://example.com"+(cmd?"":" | Out-Host");
   var pane=Stack(false);var header=Stack(false,Txt(app==null?v.Name:app.Name,15,skin.Ink,true),
    MarginOf(Para(app==null?LocalDescription(v):v.Name+"    ·    "+app.Sites.Count+" 条专属域名",13,skin.Accent),0,5));
   pane.Children.Add(Box(header,skin.Header,12,null,14));
   pane.Children.Add(Label("新终端"));
   pane.Children.Add(AlignLeft(Segments(new[]{"PowerShell","CMD"},cmd?1:0,i=>IndependentTerminal(app,route,i==1,back),122,37)));
   pane.Children.Add(Label("在现有终端运行一次"));
   var text=Para(example,12.4,skin.Ink);text.FontFamily=new FontFamily("Consolas, Microsoft YaHei UI");
   pane.Children.Add(Box(text,skin.Field,10,skin.Line,11));
   pane.Children.Add(MarginOf(Para("替换 curl.exe 及之后的示例参数。仅支持代理变量的命令会跟随。终端退出后，临时端口关闭。",12.6),0,10));
   pane.Children.Add(MarginOf(Para(DnsNotice,12.6),0,9));
   Dialog("专属终端",pane,Btn("复制示例",()=>{Clipboard.SetText(example);Notify("已复制单次运行示例。");},"copy"),
    Btn("打开终端",()=>StartIndependent("--terminal "+(cmd?"--cmd ":"")+(app!=null?SavedOptions(app):LocalOptions(v,true))),"terminal",true),538,back);
  }
 }
}

using System;
using System.Diagnostics;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Automation;

namespace PureIP {
 internal partial class MainWindow {
  void ShowTerminals(){
   var pane=Stack(false);
   int port=Terminal.Shared(engine);
   pane.Children.Add(Para("用新终端运行 curl、Git 等支持代理环境变量的命令。只影响这个窗口及其子进程，关闭后结束。",13.5,skin.Ink));
   pane.Children.Add(Label("按程序分流"));
   var shared=Choice("使用 Clash 规则",port==0?"需要可用的混合或 HTTP 端口":"127.0.0.1:"+port+"   ·   按实际发起请求的 EXE 匹配",()=>TerminalOptions(null),false,"terminal");
   shared.IsEnabled=port>0;pane.Children.Add(shared);
   pane.Children.Add(MarginOf(Choice("使用其他 VPN","从本机的 HTTP 或 SOCKS5 代理开启终端",()=>PickVpn("选择本机代理",true,v=>LocalTerminal(v),ShowTerminals),false,"laptop"),0,7));
   pane.Children.Add(Label("跟随一个应用"));
   var list=plan.Programs.Where(x=>!initialPreset||Edited()).OrderByDescending(a=>a.TerminalPort>0).ToList();
   if(list.Count==0)pane.Children.Add(Para("先给应用选线路或设置专属规则，在详情里开启「专属终端」。"));
   foreach(var item in list){
    var a=item;
    var row=Cols(-1,0);bool enabled=a.TerminalPort!=0;
    var live=session==null||session.Existing==null?null:session.Existing.Plan.Programs.FirstOrDefault(x=>x.Id==a.Id);
    bool ready=enabled&&live!=null&&Util.J(live)==Util.J(a)&&!Dirty();
    string description=Via(a)+(enabled?"   ·   "+a.TerminalPort:"");
    var name=Stack(false,Txt(a.Name,13.5,skin.Ink,true),MarginOf(Txt(description,12,skin.Sub),0,3));name.ToolTip=description;
    Put(row,MarginOf(name,1,0,12));
    var button=Btn(ready?"打开":enabled?"待应用":"启用",()=>{
     if(ready){TerminalOptions(a);return;}
     if(enabled){CloseDialog();ConfirmApply();return;}
     a.TerminalPort=Terminal.Allocate(plan,engine);AppChanged(a);ConfirmApply();
    },ready?"terminal":enabled?"check":"plus",false,31);
    AutomationProperties.SetName(button,a.Name+" "+(ready?"打开专属终端":enabled?"应用专属终端":"启用专属终端"));
    Put(row,button,1);
    pane.Children.Add(MarginOf(Box(row,skin.Field,12,skin.Line,11),0,0,5,6));
   }
   pane.Children.Add(MarginOf(Para("专属终端优先匹配所选应用的规则。启用后会在本机增加一个 HTTP 端口，关闭终端窗口不会移除端口。可在应用详情中关闭并应用。",12),0,9));
   Dialog("终端代理",pane,null,Btn("完成",CloseDialog,null,true),548);
  }
  internal void LocalTerminal(LocalRoute local){TerminalOptions(null,false,local);}
  internal void TerminalOptions(ProgramRule selected,bool cmd=false,LocalRoute local=null){
   var pane=Stack(false);
   var port=local!=null?local.Port:selected==null?Terminal.Shared(engine):selected.TerminalPort;
   var kind=local==null?"http":local.Kind;
   bool ipv6=local!=null&&local.IPv6;
   string uri=LocalProxy.UriFor(kind,port,ipv6);
   var summary=Stack(false,Txt(local!=null?local.Name:selected==null?"按应用规则分流":selected.Name,15,skin.Ink,true),
    MarginOf(Para(local!=null?"直接使用本机代理，使用前再次核对来源。":selected==null?"按发起网络请求的程序匹配。未单独配置的程序使用现有 Clash 规则。":Via(selected),12.5),0,4),
    MarginOf(Txt(uri,13.5,skin.Accent,true),0,8));
   pane.Children.Add(Box(summary,skin.Header,12,null,14));
   pane.Children.Add(Label("终端类型"));
   pane.Children.Add(AlignLeft(Segments(new[]{"PowerShell","CMD"},cmd?1:0,i=>TerminalOptions(selected,i==1,local),120,37)));
   pane.Children.Add(Label("在已有窗口中使用"));
   var snippet=Para(Terminal.Commands(port,cmd,kind,ipv6),12,skin.Ink);
   snippet.FontFamily=new System.Windows.Media.FontFamily("Consolas, Microsoft YaHei UI");
   pane.Children.Add(Box(snippet,skin.Field,10,skin.Line,11));
   pane.Children.Add(MarginOf(Para("复制后在对应终端粘贴执行。将覆盖该窗口的代理变量，关闭窗口即可结束。忽略环境变量的命令仍需自行指定代理或使用 TUN。",12),0,9));
   if(selected!=null)pane.Children.Add(MarginOf(Para("命令行参数    --terminal --app "+selected.Id,12),0,8));
   if(local!=null){
    string option=favorites.Saved.Any(x=>x.Id==local.Id)?"--vpn "+local.Id:"--proxy "+uri;
    pane.Children.Add(MarginOf(Para("命令行参数    --terminal "+option,12),0,8));
    if(kind=="socks5")pane.Children.Add(MarginOf(Para("需要工具支持 socks5h，例如 curl。仅支持 HTTP 代理的工具请选择 HTTP 入口。",12,skin.Warm),0,7));
   }
   Action back=local==null?(Action)ShowTerminals:()=>VpnDetails(local);
   Action<bool> use=copy=>{
    Util.Require(!testMode&&(local!=null||session!=null),"当前无法打开终端。");
    var current=session;var id=selected==null?"":selected.Id;
    var e=engine;
    var cancel=Btn("取消",CloseDialog);cancel.Tag="only";
    Dialog("终端代理",Para(local==null?"正在核对已应用的规则和监听端口…":"正在重新验证本机代理…"),null,cancel,434);
    var wait=dialog;
    BackgroundJob(()=>{
     if(local==null)return Terminal.CheckedPort(current,id);
     Catalog.Test(local,e,true);return local.Port;
    },verified=>{
     if(dialog!=wait)return;
     CloseDialog();
     Util.Require(verified==port&&current==session,"端口已变化，请刷新后重试。");
     if(copy){Clipboard.SetText(Terminal.Commands(verified,cmd,kind,ipv6));Notify("已复制 "+(cmd?"CMD":"PowerShell")+" 代理命令。粘贴到需要使用的终端窗口执行即可。");}
     else{
      var start=Terminal.Prepare(verified,cmd,null,kind,ipv6);
      start.WorkingDirectory=Environment.GetFolderPath(Environment.SpecialFolder.UserProfile);
      using(Process.Start(start)){}
     }
    },err=>{if(dialog==wait){CloseDialog();Notify(Util.Message(err));}});
   };
   Dialog("终端代理",pane,Btn("复制命令",()=>use(true),"copy"),Btn("打开终端",()=>use(false),"terminal",true),530,back);
  }
 }
}

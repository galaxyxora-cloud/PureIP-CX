using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows;
using System.Windows.Automation;
using System.Windows.Controls;

namespace PureIP {
 internal partial class MainWindow {
  internal const int VpnPage=6;
  internal VpnDiscovery vpns=new VpnDiscovery();
  internal VpnBook favorites=new VpnBook();
  internal IndependentBook localApps=new IndependentBook();
  LocalRoute controllerEntrance;
  string appError="";
  bool vpnRefreshing;
  string bookError="";
  sealed class VpnSnapshot {
   public VpnDiscovery Sources;
   public VpnBook Book=new VpnBook();
   public IndependentBook Apps=new IndependentBook();
   public LocalRoute Controller=null;
   public string AppError="";
   public string Error="";
  }
  static VpnSnapshot ReadVpns(Engine engine,IEnumerable<string> paths,Session current){
   var reserved=current==null||current.Existing==null?new int[0]:current.Existing.Plan.Programs.Select(a=>a.TerminalPort).ToArray();
   var data=new VpnSnapshot{Sources=VpnDiscovery.Read(engine,paths,reserved)};
   try{data.Book=VpnBook.Open();}catch(Exception e){data.Error=Util.Message(e);}
   try{data.Apps=IndependentBook.Open();}catch(Exception e){data.AppError=IndependentBook.Error(e);}
   if(engine.ServerPid>4&&Terminal.Shared(engine)>0)try{
    var currentPort=new LocalRoute{Kind="http",Port=Terminal.Shared(engine)};
    var live=Catalog.VerifyLocal(currentPort,new Engine());
    if(live.Pid==engine.ServerPid){currentPort.Binding=live.Binding;currentPort.Name="Clash 本机代理";data.Controller=currentPort;}
   }catch{}
   return data;
  }
  void AcceptSnapshot(VpnSnapshot data){
   vpns=data.Sources;favorites=data.Book;bookError=data.Error;
   localApps=data.Apps;appError=data.AppError;controllerEntrance=data.Controller;
  }
  void RefreshVpns(Action next){
   if(vpnRefreshing||busy)return;
   if(testMode){next();return;}
   var before=session;var active=engine;vpnRefreshing=true;
   BackgroundJob(()=>ReadVpns(active,Catalog.RunningPaths(),before),data=>{
    vpnRefreshing=false;
    if(before!=session||busy)return;
    AcceptSnapshot(data);next();
   },ex=>{vpnRefreshing=false;Notify(Util.Message(ex));});
  }
  void StandaloneMenu(StackPanel menus){
   Action<string,string,Action> action=(name,icon,click)=>{
    var row=Cols(23,-1);
    Put(row,Art.Glyph(icon,skin.Sub,18));Put(row,MarginOf(Txt(name,14,skin.Ink),11),1);
    var b=ButtonOf(row,click,null,39,0,name);b.Padding=Space(12,0,12,0);b.HorizontalContentAlignment=HorizontalAlignment.Stretch;
    menus.Children.Add(MarginOf(b,0,0,0,4));
   };
   action("启动应用","apps",()=>PickVpn("为应用选择出口",v=>PickLaunch(v),null));
   action("终端代理","terminal",()=>PickVpn("为终端选择出口",v=>LocalTerminal(v),null));
   action("IP 纯净度","shield",()=>PickVpn("选择待测出口",v=>LocalCheck(v),null));
   action("分流说明","info",ShowControllerHelp);
  }
  void ShowControllerHelp(){
   var pane=Stack(false);
   pane.Children.Add(Para("在「独立分流」为应用选择本机代理或 VPN 网卡。点「启动」或「终端」后，程序先通过选中线路检查出口和加密 DNS。",14,skin.Ink));
   pane.Children.Add(Label("兼容范围"));
   pane.Children.Add(Para("启动模式适用于读取代理环境变量或支持代理参数的程序。需要从原快捷方式启动或应用忽略代理时，可了解「进程接管」。",13.5));
   pane.Children.Add(Label("需要订阅节点或编辑 Clash 规则"));
   pane.Children.Add(Para("打开 Clash Verge Rev，选择订阅并切换到规则模式，点击下方「重新连接」。独立分流记录会保留。",13.5));
   if(problem!="")pane.Children.Add(MarginOf(Para(problem,12.5,skin.Warm),0,12));
   Dialog("独立模式与应用分流",pane,null,Btn("重新连接",()=>{CloseDialog();standalone=false;page=VpnPage;Renew();},"refresh",true),502);
  }
  void ChooseStandalone(){
   string text="本次运行将停止读取 Clash 配置，保留已应用的规则和系统网络设置。可随时点「接入 Clash」返回。";
   if(Edited())text+=" 切换会放弃当前未应用的编辑。";
   Confirm("切换到独立模式",text,"切换模式",()=>{
    standalone=true;
    if(testMode){offline=true;page=VpnPage;plan=new Plan();initialPlan=baseline=Util.J(plan);initialPreset=false;session=null;engine=new Engine();Draw();}
    else LoadAll(false,false);
   });
  }
  static string KindName(LocalRoute route){return route.Kind=="direct"?"VPN 网卡":route.Kind.ToUpperInvariant();}
  static string SourceNote(VpnSource source){
   if(source.IsAdapter)return source.Source+"  ·  "+source.Routes;
   return source.Endpoint()+"  ·  "+source.Source+(source.Hint==""?"":"  ·  "+source.Hint.ToUpperInvariant()+" 提示");
  }
  FrameworkElement VpnRow(string name,string note,string icon,string action,Action next,bool warm=false){
   var row=Cols(49,-1,0);
   var logo=Box(Art.Glyph(icon,skin.Accent,19),skin.Soft,10);
   logo.Width=36;logo.Height=36;logo.HorizontalAlignment=HorizontalAlignment.Left;
   Put(row,logo);
   var caption=Stack(false,Txt(name,14,skin.Ink,true),MarginOf(Txt(note,12.4,warm?skin.Warm:skin.Sub),0,3));
   caption.ToolTip=name+"\n"+note;Put(row,MarginOf(caption,0,0,10),1);
   var control=Btn(action,next,null,false,32);
   AutomationProperties.SetName(control,name+" "+action);Put(row,control,2);
   return MarginOf(row,4,9,7,9);
  }
  internal void LocalNetworkPage(){
   var refresh=Btn("重新识别",()=>RefreshVpns(()=>{if(page==VpnPage&&dialog==null){Draw();Flash("已更新本机出口列表。");}}),"refresh");
   if(!offline)Put(header,MarginOf(Btn("独立模式",ChooseStandalone,"switch"),0,0,10),1);
   Put(header,MarginOf(refresh,0,0,10),2);
   Put(header,Btn("手动接入",()=>ManualVpn(VpnDetails,null),"plus",true),3);
   var grid=Put(body,Rows(0,-1));
   var top=Cols(51,-1,0);
   var icon=Box(Art.Glyph("laptop",skin.Accent,21),skin.Nav,12);icon.Width=38;icon.Height=38;icon.HorizontalAlignment=HorizontalAlignment.Left;Put(top,icon);
   var candidates=vpns.Items.Where(x=>!x.IsAdapter&&(x.Suggested||favorites.Saved.Any(v=>x.Matches(v)))).ToList();
   var nics=vpns.Items.Where(x=>x.IsAdapter).ToList();
   var details=Stack(false,Txt(offline?"独立模式  ·  使用本机出口":"本机出口  ·  可加入应用分流",15,skin.Ink,true),
    MarginOf(Txt("本机代理 "+candidates.Count+"     /     虚拟网卡 "+nics.Count+"     /     收藏 "+favorites.Saved.Count,12.5,skin.Sub),0,4));
   Put(top,MarginOf(details,0,0,10),1);
   Put(top,Btn("按进程查找",()=>PortPicker(VpnDetails,null),"search",false,33),2);
   var topCard=Box(top,skin.Header,15,skin.Line);topCard.Padding=Space(16,13,14,13);Put(grid,MarginOf(topCard,0,0,0,12));
   var list=ListBody(grid);
   Action<string> section=text=>list.Children.Add(MarginOf(Txt(text,13.3,skin.Sub,true),4,list.Children.Count==0?1:15,0,4));
   Action<List<VpnSource>> show=items=>{
    foreach(var item in items){
     var source=item;
     list.Children.Add(VpnRow(source.Title,SourceNote(source),source.IsAdapter?"laptop":"server",source.IsAdapter?"查看":"验证",()=>InspectVpn(source,VpnDetails,null)));
     list.Children.Add(Separator());
    }
   };
   if(bookError!="")list.Children.Add(Para(bookError,13,skin.Warm));
   if(vpns.Warnings.Count>0)list.Children.Add(Para(String.Join("、",vpns.Warnings),13,skin.Warm));
   if(favorites.Saved.Count>0){
    section("已收藏");
    foreach(var entry in favorites.Saved){
     var v=entry;var live=vpns.Find(v);
     string status=KindName(v)+"  ·  "+v.Address()+"  ·  "+(live==null?"未连接或来源已变化":live.Owner);
     list.Children.Add(VpnRow(v.Name,status,"link",live==null?"管理":"使用",()=>ViewFavorite(v),live==null));
     list.Children.Add(Separator());
    }
   }
   var fresh=candidates.Where(x=>!favorites.Saved.Any(s=>x.Matches(s))).ToList();
   if(fresh.Count>0){section("本机代理  ·  选择后验证协议");show(fresh);}
   var interfaces=nics.Where(x=>!favorites.Saved.Any(s=>x.Matches(s))).ToList();
   if(interfaces.Count>0){section("已连接虚拟网卡  ·  请确认由 VPN 提供");show(interfaces);}
   if(candidates.Count+nics.Count==0){
    var title=Txt("暂未识别到其他出口",16,skin.Ink,true);
    var msg=Para("先连接 VPN 或打开客户端的本机代理。客户端使用自定义端口时，可按进程查找，或填写本机端口。",13);
    msg.MaxWidth=450;msg.TextAlignment=title.TextAlignment=TextAlignment.Center;
    var panel=Stack(false,Art.Glyph("route",skin.Accent,30),MarginOf(title,0,12,0,7),msg);
    panel.HorizontalAlignment=HorizontalAlignment.Center;
    list.Children.Add(MarginOf(panel,8,26,8,22));
   }
   if(vpns.Clients.Count>0)list.Children.Add(MarginOf(Para("检测到客户端进程    "+String.Join("、",vpns.Clients.Take(6))+"。进程运行不代表隧道已连接。",12.5),4,10,4,0));
   list.Children.Add(MarginOf(Para("重新识别只读取 Windows 本机信息。验证代理只检查选中的本机入口。检测公网 IP 需另行确认。",12.4),4,14,8,4));
  }
  void PortPicker(Action<LocalRoute> picked,Action back){
   var panel=Rows(46,44,-1);panel.Height=Math.Min(385,Math.Max(248,Height-225));
   Put(panel,Para("按进程名、PID 或端口查找，只选择你信任的客户端。普通服务也可能监听本机端口。",12.5));
   var list=Stack(false);list.VerticalAlignment=VerticalAlignment.Top;var scroll=Scroll(list);Put(panel,scroll,0,2);
   Action<string> render=text=>{
    list.Children.Clear();string term=text.Trim();
    var found=vpns.Items.Where(x=>!x.IsAdapter&&(x.Owner+" "+x.Port+" "+x.Pid).IndexOf(term,StringComparison.OrdinalIgnoreCase)>=0).ToList();
    foreach(var item in found.Take(80)){
     var s=item;
     var row=Choice(s.Owner+"   ·   "+s.Port,"PID "+s.Pid+"   /   "+s.Endpoint()+(s.Wildcard?"   ·   监听所有地址":""),()=>InspectVpn(s,picked,()=>PortPicker(picked,back)),false,"server");
     list.Children.Add(MarginOf(row,0,5,5));
    }
    if(found.Count==0)list.Children.Add(MarginOf(Para("没有匹配的本机端口。请先开启客户端的 HTTP 或 SOCKS5 代理，再重新识别。"),0,15));
    if(found.Count>80)list.Children.Add(MarginOf(Para("仅显示前 80 项，请输入进程名缩小范围。"),0,10));
    scroll.ScrollToTop();
   };
   TextBox field;Put(panel,SearchBox("搜索进程名、PID 或端口","",render,out field),0,1);render("");
   Dialog("按进程查找本机代理",panel,Btn("重新识别",()=>{var wait=dialog;RefreshVpns(()=>{if(dialog==wait)PortPicker(picked,back);});},"refresh"),null,540,back,false);
  }
 }
}

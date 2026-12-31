using System;
using System.Linq;
using System.Windows;
using System.Windows.Controls;

namespace PureIP {
 internal partial class MainWindow {
  void PickVpn(string caption,Action<LocalRoute> picked,Action back,bool independent=false){
   var pane=Stack(false);
   Action again=()=>PickVpn(caption,picked,back,independent);
   var managed=independent?controllerEntrance:null;
   var saved=favorites.Saved.Where(x=>vpns.Find(x)!=null).ToArray();
   foreach(var record in saved){
    var v=record;
    pane.Children.Add(MarginOf(Choice(v.Name,"收藏  ·  "+LocalDescription(v),()=>VerifyFavorite(v,picked,again),false,"link"),0,0,5,6));
   }
   var candidates=vpns.Items.Where(x=>(x.Suggested||x.IsAdapter)&&!saved.Any(v=>x.Matches(v))).ToList();
   foreach(var item in candidates){
    var source=item;
    pane.Children.Add(MarginOf(Choice(source.Title,SourceNote(source),()=>InspectVpn(source,picked,again),false,source.IsAdapter?"laptop":"server"),0,0,5,6));
   }
   if(managed!=null)pane.Children.Add(MarginOf(Choice(managed.Name,"仅用本机 HTTP 端口  ·  "+managed.Address(),()=>
    WorkOnVpn("核对本机出口","正在验证本机代理…",()=>{Catalog.Test(managed,new Engine(),true);return Util.Clone(managed);},picked,again),false,"link"),0,0,5,6));
   if(saved.Length+candidates.Count==0&&managed==null)pane.Children.Add(MarginOf(Para("没有匹配的本机出口。请先开启客户端的本地代理，或按进程查找监听端口。"),0,3,0,10));
   pane.Children.Add(Choice("按进程查找","从本机监听列表中选择客户端和端口",()=>PortPicker(picked,again),false,"search"));
   Dialog(caption,pane,Btn("手动接入",()=>ManualVpn(picked,again),"plus"),null,520,back);
  }
  void InspectVpn(VpnSource source,Action<LocalRoute> picked,Action back,string initial=""){
   if(source.IsAdapter){
    var pane=Stack(false,Txt(source.Title,16,skin.Ink,true),MarginOf(Para(source.Owner+"  ·  "+source.Source),0,5),
     MarginOf(Para(source.Routes,14,skin.Accent),0,12),
     MarginOf(Para("请确认这张网卡来自你连接的 VPN。组网工具可能只能访问内网，路由记录无法保证公网出口。",13),0,10));
    Dialog("确认虚拟网卡",pane,null,Btn("使用网卡",()=>VerifySource(source,"direct",picked,back),"check",true),488,back);return;
   }
   int index=initial=="http"?1:initial=="socks5"?2:0;
   Action show=null;show=()=>{
    var pane=Stack(false);
    var detail=Stack(false,Txt(source.Owner+"    ·    PID "+source.Pid,14.5,skin.Ink,true),
     MarginOf(Txt(source.Endpoint()+"    /    "+source.Source,13,skin.Accent),0,5));
    pane.Children.Add(Box(detail,skin.Header,12,null,13));
    pane.Children.Add(Label("接入协议"));
    pane.Children.Add(AlignLeft(Segments(new[]{"自动识别","HTTP","SOCKS5"},index,i=>{index=i;show();},116,38)));
    pane.Children.Add(MarginOf(Para("仅验证选中的本机端口。HTTP 需要支持到本机的 CONNECT 隧道，SOCKS5 需允许免认证握手。",13),0,12));
    if(source.Wildcard)pane.Children.Add(MarginOf(Para("此端口还监听其他网络地址，请确认客户端的局域网设置。",12.5,skin.Warm),0,9));
    Dialog("验证本机代理",pane,null,Btn("开始验证",()=>VerifySource(source,new[]{"","http","socks5"}[index],picked,show),"pulse",true),480,back);
   };show();
  }
  void ManualVpn(Action<LocalRoute> picked,Action back){
   TextBox box;var pane=Stack(false);
   pane.Children.Add(Para("仅填写本机端口，或粘贴完整的本机 HTTP / SOCKS5 地址。",13));
   pane.Children.Add(Label("端口或地址"));pane.Children.Add(Input("",out box));
   pane.Children.Add(MarginOf(Para("例如 10808、http://127.0.0.1:10809 或 socks5h://localhost:10808。无需提供账号或订阅。",12),0,8));
   Dialog("手动接入",pane,null,Btn("查找进程",()=>{
    string value=box.Text.Trim();int port;LocalRoute typed=null;
    if(!Int32.TryParse(value,out port)){typed=LocalProxy.Parse(value);port=typed.Port;}
    Util.Require(port>0&&port<=65535,"请输入 1 到 65535 的端口。");
    var prior=dialog;
    RefreshVpns(()=>{
     if(prior!=dialog)return;
     var candidate=vpns.Items.FirstOrDefault(s=>s.Port==port&&!s.IsAdapter&&(typed==null||typed.IPv6==s.IPv6));
     if(candidate==null){Notify("未发现可用的本机端口。请确认代理正在运行，且端口不属于当前分流内核或系统服务。");return;}
     InspectVpn(candidate,picked,()=>ManualVpn(picked,back),typed==null?"":typed.Kind);
    });
   },"search",true),484,back);
  }
  void WorkOnVpn<T>(string title,string note,Func<T> work,Action<T> done,Action back){
   var cancel=Btn("取消",Back);cancel.Tag="only";Dialog(title,Para(note,14,skin.Ink),null,cancel,448,back);
   var wait=dialog;
   BackgroundJob(work,value=>{
    if(wait!=dialog)return;
    CloseDialog();done(value);
   },error=>{
    if(wait==dialog)Dialog("操作未完成",Para(IndependentBook.Error(error),14,skin.Ink),null,Btn("返回",Back,null,true),468,back);
   });
  }
  void VerifySource(VpnSource source,string kind,Action<LocalRoute> picked,Action back){
   Action<LocalRoute> ready=route=>{
    var saved=favorites.Saved.FirstOrDefault(v=>VpnBook.SameEndpoint(v,route)&&v.Binding==route.Binding);
    picked(saved==null?route:Util.Clone(saved));
   };
   if(testMode){CloseDialog();ready(source.Create(kind==""?"http":kind));return;}
   var e=engine;
   WorkOnVpn("核对本机出口","正在核对 "+source.Title+" 的"+(source.IsAdapter?"网卡状态…":"监听进程和代理协议…"),()=>LocalProxy.Identify(source,e,kind),ready,back);
  }
  void VerifyFavorite(LocalRoute v,Action<LocalRoute> picked,Action back){
   if(testMode){CloseDialog();picked(Util.Clone(v));return;}
   var e=engine;
   WorkOnVpn("验证收藏","正在核对 "+v.Name+" 的来源与连接…",()=>{Catalog.Test(v,e,true);return Util.Clone(v);},picked,back);
  }
  void ViewFavorite(LocalRoute v){
   if(vpns.Find(v)!=null){VerifyFavorite(v,VpnDetails,()=>EditFavorite(v,false));return;}
   var pane=Stack(false,Txt(v.Name,15,skin.Ink,true),MarginOf(Para(LocalDescription(v)),0,5),
    MarginOf(Para("之前的进程或网卡已不可用。已停止使用该收藏，请先连接原客户端，或重新选择并验证新的入口。",13,skin.Warm),0,12));
   Dialog("管理收藏",pane,Btn("移除收藏",()=>RemoveFavorite(v)),Btn("重新选择",()=>PickVpn("选择替换出口",n=>{
    var replacement=Util.Clone(n);replacement.Id=v.Id;replacement.Name=v.Name;EditFavorite(replacement);
   },()=>ViewFavorite(v)),"switch",true),470);
  }
  void RemoveFavorite(LocalRoute v){
   Confirm("移除本机收藏","只从本机收藏中移除「"+v.Name+"」。已应用的订阅分流规则和其他程序不受影响。","移除",()=>{
    favorites.Remove(v.Id);Draw();Flash("已移除本机收藏。");
   });
  }
  void EditFavorite(LocalRoute v,bool verified=true){
   Util.Require(bookError=="",bookError);
   var existing=favorites.Saved.FirstOrDefault(x=>x.Id==v.Id);
   TextBox name;var pane=Stack(false);
   pane.Children.Add(Para(LocalDescription(v),13,skin.Accent));
   pane.Children.Add(Label("收藏名称"));pane.Children.Add(Input(v.Name,out name));
   pane.Children.Add(MarginOf(Para("收藏保存在本机 CX-Data，与订阅独立。下次使用会重新核对来源，不会修改客户端配置。",12.5),0,11));
   Dialog(existing==null?"收藏本机出口":"编辑本机收藏",pane,existing==null?null:Btn("移除收藏",()=>RemoveFavorite(existing)),Btn("保存收藏",()=>{
    var record=Util.Clone(v);record.Name=name.Text.Trim();
    favorites.Store(record);Draw();Flash("已收藏 "+record.Name+"。");
   },"check",true),478,verified?(Action)(()=>VpnDetails(v)):null);
  }
  internal void VpnDetails(LocalRoute v){
   var pane=Stack(false);bool nic=v.Kind=="direct";
   var source=vpns.Find(v);
   string text=nic?(source==null?"网卡已连接":source.Routes):v.Kind=="http"?"HTTP 回环验证通过":"SOCKS5 免认证握手通过";
   var detail=Stack(false,Txt(v.Name,15,skin.Ink,true),MarginOf(Txt(text,13,skin.Good,true),0,5),
    MarginOf(Txt(v.Address()+(source!=null&&!nic?"   /   "+source.Owner:""),12.5,skin.Sub),0,5));
   pane.Children.Add(Box(detail,skin.Header,12,null,14));
   Action<string,string,string,Action> add=(title,note,icon,action)=>pane.Children.Add(MarginOf(Choice(title,note,action,false,icon),0,8,4));
   add("保存应用分流","指定应用、专属域名和终端，无需 Clash","shield",()=>PickIndependent(v,()=>VpnDetails(v)));
   add("启动应用","仅本次使用，先核对出口和加密 DNS","apps",()=>PickLaunch(v));
   add("终端代理",nic?"通过绑定网卡的临时代理开启终端":"打开 PowerShell、CMD 或复制单次命令","terminal",()=>LocalTerminal(v));
   add("IP 纯净度","按需检查公网出口、地区与评分","shield",()=>LocalCheck(v));
   if(!offline)add("加入应用分流","作为当前订阅的出站，再给应用选择线路","route",()=>UseVpnInPlan(v,null));
   var saved=favorites.Saved.Any(x=>x.Id==v.Id);
   Dialog("使用本机出口",pane,Btn(saved?"编辑收藏":"收藏",()=>EditFavorite(v),saved?"edit":"plus"),Btn("完成",CloseDialog,null,true),488);
  }
  void UseVpnInPlan(LocalRoute route,Action<string> select){
   Util.Require(!offline,"请先连接分流内核。");
   var found=plan.Locals.FirstOrDefault(x=>VpnBook.SameEndpoint(x,route));
   Action insert=()=>{
    if(found==null){
     Util.Require(plan.Locals.Count<64,"本地 VPN 最多支持 64 个出口。");
     var added=Util.Clone(route);added.Id=Util.Id();
     string baseName=added.Name.Length<=56?added.Name:added.Name.Substring(0,56);
     for(int n=2;plan.Locals.Any(x=>Util.Same(x.Name,added.Name));n++)added.Name=baseName+" ("+n+")";
     plan.Locals.Add(added);found=added;
    }else found.Binding=route.Binding;
    CloseDialog();
    if(select!=null){select(found.Key());return;}
    page=0;query="";filter="全部";Changed();Flash("已加入「"+found.Name+"」。在应用的「选线路 → 本地 VPN」中选择它。");
   };
   if(found!=null&&!String.IsNullOrEmpty(found.Binding)&&found.Binding!=route.Binding)
    Confirm("更新出口来源","此地址以前由其他进程或网卡提供。更新后，使用「"+found.Name+"」的应用都将使用新来源。","确认更新",insert);
   else insert();
  }
 }
}

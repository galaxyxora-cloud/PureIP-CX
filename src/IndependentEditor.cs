using System;
using System.IO;
using System.Linq;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using Microsoft.Win32;

namespace PureIP {
 internal partial class MainWindow {
  void PickIndependent(LocalRoute route,Action back){
   Util.Require(appError=="",appError);
   Action<string,string> choose=(path,label)=>{
    if(!testMode)path=Catalog.LaunchPath(path);
    Util.Require(!Catalog.Blocked(path)&&VpnDiscovery.Client(path)==""&&!Util.Same(path,RunnerName),"不能选择代理内核、系统服务或配置器自身。");
    var existing=localApps.Apps.FirstOrDefault(x=>Util.Same(x.Path,path));
    if(String.IsNullOrWhiteSpace(label))label=Path.GetFileNameWithoutExtension(path);
    var draft=existing==null?new IndependentApp{Path=path,Name=label.Length>64?label.Substring(0,64).Trim():label}:Util.Clone(existing);
    if(route!=null)draft.Route=Util.Clone(route);
    EditIndependent(draft,()=>PickIndependent(route,back));
   };
   var box=Rows(48,46,-1);box.Height=Math.Min(428,Math.Max(252,Height-218));
   Put(box,Para(route==null?"选择要单独分流的应用。也可以从磁盘指定 EXE 文件。":"选中应用后，可将默认线路设为「"+route.Name+"」。",13));
   var list=new StackPanel();var scroll=Scroll(list);Put(box,scroll,0,2);
   Action<string> render=text=>{
    var term=text.Trim();list.Children.Clear();
    var apps=inventory.Where(a=>a.Path!=""&&!Catalog.Blocked(a.Path)&&VpnDiscovery.Client(a.Path)==""&&
     (route==null||VpnDiscovery.Identity("exe",a.Path)!=route.Binding)&&(a.Name+" "+a.Path).IndexOf(term,StringComparison.OrdinalIgnoreCase)>=0)
     .OrderByDescending(a=>running.Contains(a.Path)).ThenBy(a=>a.SystemApp).ThenByDescending(Catalog.Prominent).ThenBy(a=>a.Name).ToArray();
    foreach(var entry in apps.Take(64)){
     var a=entry;
     bool saved=localApps.Apps.Any(x=>Util.Same(x.Path,a.Path));
     list.Children.Add(MarginOf(Choice(a.Name,(saved?"已配置  ·  ":running.Contains(a.Path)?"运行中  ·  ":"")+a.Path,()=>choose(a.Path,a.Name),false,"apps"),0,3,4,2));
    }
    if(apps.Length==0)list.Children.Add(MarginOf(Para("没有匹配的程序，可用「选择 EXE」手动添加。"),0,12));
    if(apps.Length>64)list.Children.Add(MarginOf(Para("可搜索名称或路径以查看更多应用。"),0,10));
    scroll.ScrollToTop();
   };
   TextBox field;Put(box,SearchBox("搜索应用或路径","",render,out field),0,1);render("");
   var file=Btn("选择 EXE",()=>{
    var picker=new OpenFileDialog{Title="选择要独立分流的应用",Filter="应用程序 (*.exe)|*.exe",CheckFileExists=true,Multiselect=false};
    if(picker.ShowDialog(this)==true)choose(picker.FileName,"");
   },"plus");
   Dialog("选择分流应用",box,file,null,575,back,false);
  }
  internal void EditIndependent(IndependentApp app,Action back=null){
   bool existing=localApps.Apps.Any(x=>x.Id==app.Id);
   app.PrunePins();
   Action again=()=>EditIndependent(app,back);
   TextBox name;var pane=Stack(false);
   pane.Children.Add(Txt("应用名称",13,skin.Sub,true));pane.Children.Add(MarginOf(Input(app.Name,out name),0,8));
   name.MaxLength=64;name.TextChanged+=(s,e)=>app.Name=name.Text;
   pane.Children.Add(MarginOf(Para(app.Path,12.2),0,5));pane.Children.Add(Label("默认出口"));
   pane.Children.Add(Choice(IndependentApp.Caption(app.Route),app.Route==null?"本机 HTTP、SOCKS5 代理或已连接的 VPN 网卡":LocalDescription(app.Route),
    ()=>PickVpn("选择应用出口",v=>{app.Route=v;again();},again,true),false,"route"));
   var heading=Cols(-1,0);
   Put(heading,Txt("专属域名   "+app.Sites.Count,13,skin.Sub,true));
   Put(heading,Btn("添加域名",()=>EditIndependentSite(app,null,again),"plus",false,30),1);
   pane.Children.Add(MarginOf(heading,0,14,0,5));
   if(app.Sites.Count==0)pane.Children.Add(Para("未命中的网站使用默认出口。可为某个网站切换 VPN 或拦截它。",12.6));
   foreach(var item in app.Ordered()){
    var site=item;
    var row=Cols(-1,27);
    Put(row,Choice(site.Host,(site.Suffix?"含子域名":"仅此域名")+"    /    "+IndependentApp.Caption(site.Route),()=>EditIndependentSite(app,site,again),false,"globe"));
    Put(row,IconButton("close","移除 "+site.Host,()=>{app.Sites.Remove(site);again();},26),1);
    pane.Children.Add(MarginOf(row,0,4,4,1));
   }
   if(Catalog.SafeFolder(app.Path))pane.Children.Add(MarginOf(CheckLine("进程接管时包含同目录和子目录的 EXE",app.Folder,()=>{app.Folder=!app.Folder;again();}),0,10));
   if(app.Pins.Count>0)pane.Children.Add(MarginOf(Para("已锁定 "+app.Pins.Count+" 个出口 IP。更换出口后请重新验证。",12.4,skin.Accent),0,9));
   pane.Children.Add(MarginOf(Para("仅保存到本机。启动时验证线路并启用 Cloudflare 加密 DNS，未通过则停止。",12.4),0,10));
   Dialog(existing?"编辑独立分流":"添加独立分流",pane,existing?Btn("移除分流",()=>RemoveIndependent(app)):null,Btn("保存分流",()=>{
    app.Name=name.Text.Trim();app.Validate();
    Action save=()=>{localApps.Save(app);page=IndependentPage;Draw();Flash("已保存 "+app.Name+"。新启动的应用和终端将使用此配置。");};
    if(testMode){save();return;}
    WorkOnVpn("检查本机线路","核对应用路径、代理进程和网卡状态。保存不会访问外部检测服务。",()=>{app.CheckLive(true);return true;},ok=>save(),again);
   },"check",true),556,back);
  }
  internal void InspectIndependent(IndependentApp app){
   var pane=Stack(false,Para("仅检查「"+app.Name+"」使用的线路，不启动应用。Cloudflare 将看到出口 IP 和固定测试域名。",13.5,skin.Ink));
   foreach(var v in app.Providers()){
    string pin=app.Expected(v);
    pane.Children.Add(MarginOf(Para(v.Name+"    ·    "+(pin==""?"未锁定":pin),13,skin.Accent),0,9));
   }
   pane.Children.Add(MarginOf(Para("核对结果后可以锁定 IP。锁定后，即使首次连接的出口不符也会停止。动态 IP 线路可只在会话内校验。",12.6),0,13));
   var remove=app.Pins.Count==0?null:Btn("解除锁定",()=>Confirm("解除 IP 锁定","以后每次以启动时的出口 IP 作为本次会话的基准，仍会验证加密 DNS。","确认解除",()=>{
    var draft=Util.Clone(app);draft.Pins.Clear();localApps.Save(draft);Draw();Flash("已解除跨会话 IP 锁定。");
   }));
   Dialog("验证出口和 DNS",pane,remove,Btn("开始检查",()=>{
    Util.Require(!testMode,"预览模式不会发出外部请求。");
    WorkOnVpn("验证所选出口","正在通过各条线路核对 Cloudflare 出口和加密 DNS…",()=>{
     var results=new Dictionary<string,Reading>();
     foreach(var v in app.Providers())using(var path=new VerifiedPath(v,null,app.Expected(v))){
      path.Prove();results.Add(Util.Hash(VerifiedPath.Key(v)),path.Witness);
     }
     return results;
    },results=>ShowIndependentResult(app,results),()=>InspectIndependent(app));
   },"pulse",true),515,()=>IndependentMenu(app));
  }
  internal void ShowIndependentResult(IndependentApp app,Dictionary<string,Reading> results){
   var pane=Stack(false,Txt("出口与加密 DNS 通过验证",16,skin.Good,true));
   foreach(var v in app.Providers()){
    var r=results[Util.Hash(VerifiedPath.Key(v))];
    pane.Children.Add(MarginOf(Box(Stack(false,Txt(v.Name,14,skin.Ink,true),MarginOf(Para(r.Ip+"    ·    "+r.Country,13,skin.Accent),0,4)),skin.Header,11,null,12),0,10));
   }
   pane.Children.Add(MarginOf(Para("请核对外部服务看到的 IP。锁定后保存在本机，动态 IP 变化时需要手动解除。此次结果只覆盖上面列出的连接。",13),0,10));
   Dialog("检查结果",pane,null,Btn("锁定这些 IP",()=>{
    Util.Require(results.Values.All(r=>r.Fresh()),"验证已过期，请重新检查。");
    var draft=Util.Clone(app);draft.Pins=results.ToDictionary(x=>x.Key,x=>x.Value.Ip);
    localApps.Save(draft);Draw();Flash("已锁定 "+draft.Pins.Count+" 个出口。");
   },"pin",true),516);
  }
  void EditIndependentSite(IndependentApp app,IndependentSite current,Action back){
   var draft=current==null?new IndependentSite():Util.Clone(current);
   Action show=null;show=()=>{
    TextBox input;var pane=Stack(false,Txt("域名",13,skin.Sub,true));
    pane.Children.Add(MarginOf(Input(draft.Host,out input),0,8));
    input.TextChanged+=(s,e)=>draft.Host=input.Text;
    pane.Children.Add(MarginOf(Para("例如 example.org。仅对「"+app.Name+"」和它的专属终端生效。",12.5),0,6));
    pane.Children.Add(MarginOf(CheckLine("包含子域名",draft.Suffix,()=>{draft.Suffix=!draft.Suffix;show();}),0,9));
    pane.Children.Add(Label("命中时"));
    bool use=IndependentApp.IsProvider(draft.Route);
    pane.Children.Add(Choice(use?draft.Route.Name:"选择其他出口",use?LocalDescription(draft.Route):"从本机 VPN 选择线路",()=>PickVpn("选择域名出口",v=>{draft.Route=v;show();},show,true),use,"route"));
    pane.Children.Add(MarginOf(Choice("拦截","通过专属端口的请求会在解析前被拒绝",()=>{draft.Route=new LocalRoute{Kind="reject"};show();},draft.Route!=null&&!use,"shield"),0,7));
    Dialog("域名分流",pane,null,Btn("确认域名",()=>{
     var host=Util.Domain(input.Text);
     Util.Require(draft.Route!=null,"请选择出口或拦截。");
     Util.Require(!app.Sites.Any(x=>x!=current&&x.Host==host&&x.Suffix==draft.Suffix),"相同的域名规则已存在。");
     Util.Require(current!=null||app.Sites.Count<64,"每个应用最多 64 条域名规则。");
     draft.Host=host;if(current!=null)app.Sites.Remove(current);app.Sites.Add(draft);back();
    },"check",true),500,back);
   };show();
  }
 }
}

using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Input;
using System.Linq;
using System.IO;
using System.Net.NetworkInformation;
using System.Text;

namespace PureIP {
 internal partial class MainWindow {
  static string GroupType(string s){return s=="Selector"?"手动选择":s=="URLTest"?"自动测速":s=="Fallback"?"故障转移":s=="LoadBalance"?"负载均衡":s;}
  static string LocalDescription(LocalRoute v){return (v.Kind=="direct"?"VPN 网卡":v.Kind.ToUpperInvariant()+"  ·  TCP")+"    "+v.Address();}
  Grid PageRows(string description,string icon="info"){
   var g=Put(body,Rows(0,-1));var tip=Cols(24,-1);
   Put(tip,Art.Glyph(icon,skin.Accent,17));Put(tip,MarginOf(Para(description),5),1);
   Put(g,MarginOf(tip,0,2,0,14));return g;
  }
  StackPanel ListBody(Grid g){
   var list=new StackPanel();
   Put(g,Card(Scroll(list),14),0,1);return list;
  }
  void Blank(StackPanel list,string icon,string title,string help,string action=null,Action click=null){
   var empty=Stack(false,Art.Glyph(icon,skin.Accent,35));
   var h=Txt(title,17,skin.Ink,true);h.TextAlignment=TextAlignment.Center;
   var t=Para(help);t.MaxWidth=470;t.TextAlignment=TextAlignment.Center;
   empty.Children.Add(MarginOf(h,0,14,0,6));empty.Children.Add(t);
   if(action!=null){var b=Btn(action,click,"plus");b.HorizontalAlignment=HorizontalAlignment.Center;empty.Children.Add(MarginOf(b,0,16));}
   list.Children.Add(MarginOf(empty,24,75,24,25));
  }
  void Routes(){
   Put(header,MarginOf(Btn("默认线路",()=>ChooseRoute(plan.Default,key=>{plan.Default=key;Changed();},false,false),"switch"),0,0,10),1);
   Put(header,Btn("添加本地 VPN",()=>EditLocal(null),"plus",true),2);
   var g=PageRows("选择策略组会随 Clash 切换，选择单个节点会固定出口。这里只设置本方案的默认线路，不切换 Clash 的全局节点。","route");
   var list=ListBody(g);
   list.Children.Add(MarginOf(Choice(plan.Friendly(plan.Default),Resolved("default"),()=>ChooseRoute(plan.Default,key=>{plan.Default=key;Changed();},false,false),true,"link"),0,0,4));
   list.Children.Add(Label("本地 VPN  ·  "+plan.Locals.Count));
   list.Children.Add(MarginOf(Choice("识别本机出口","从正在运行的代理进程或已连接的虚拟网卡中选择",()=>{page=VpnPage;Draw();},false,"search"),0,0,4,6));
   foreach(var v in plan.Locals){
    list.Children.Add(MarginOf(Choice(v.Name,LocalDescription(v)+(plan.Uses(v.Key())?"   ·   使用中":""),()=>EditLocal(v),false,"laptop"),0,0,4,6));
   }
   var groups=engine.Exits.Values.Where(x=>x.IsGroup&&x.Selectable()).OrderByDescending(x=>x.Name==engine.Main).ThenBy(x=>x.Name).ToList();
   list.Children.Add(Label("策略组  ·  "+groups.Count));
   foreach(var ex in groups){
    var key="node:"+ex.Name;
    list.Children.Add(MarginOf(Choice(Util.Clean(ex.Name)+"   ·   "+GroupType(ex.Type)+"   ·   "+ex.Members.Count+" 项",engine.Chain(ex.Name),()=>{
     var info=Stack(false);
     info.Children.Add(Para("当前链路    "+engine.Chain(ex.Name),14,skin.Ink));
     info.Children.Add(Label("选择该组内的独立出口"));
     foreach(string item in ex.Members.Where(n=>engine.Exits.ContainsKey(n)&&engine.Exits[n].Selectable())){
      string member=item;var leaf=engine.Exits[member];
      info.Children.Add(MarginOf(Choice(Util.Clean(member),GroupType(leaf.Type),()=>{plan.Default=leaf.Key();Changed();},plan.Default==leaf.Key()),0,0,8,6));
     }
     Dialog(Util.Clean(ex.Name),info,null,Btn("将此组设为默认",()=>{plan.Default=key;Changed();},"check",true));
    },plan.Default==key,"layers"),0,0,4,6));
   }
   int count=engine.Exits.Values.Count(x=>!x.IsGroup&&x.Selectable());
   list.Children.Add(MarginOf(Choice("浏览全部节点  ·  "+count,"搜索节点名称并选择固定出口",()=>ChooseRoute("fixed:",key=>{plan.Default=key;Changed();},false,false),false,"server"),0,10,4,5));
  }
  internal void EditLocal(LocalRoute old){
   var v=old==null?new LocalRoute():Util.Clone(old);
   string port=v.Port.ToString();
   string[] types={"socks5","http","direct"};
   Action show=null;show=()=>{
    var pane=Stack(false);TextBox name;
    pane.Children.Add(Label("显示名称"));pane.Children.Add(Input(v.Name,out name));name.TextChanged+=(o,e)=>v.Name=name.Text.Trim();
    pane.Children.Add(Label("接入方式"));
    pane.Children.Add(AlignLeft(Segments(new[]{"SOCKS5","HTTP","VPN 网卡"},Array.IndexOf(types,v.Kind),i=>{v.Kind=types[i];show();},113,39)));
    if(v.Kind=="direct"){
     var available=vpns.Items.Where(x=>x.IsAdapter).Select(x=>x.Adapter).ToList();
     var label=Cols(-1,0);Put(label,Label("已连接虚拟网卡"));Put(label,IconButton("refresh","刷新网卡",()=>{var wait=dialog;RefreshVpns(()=>{if(wait==dialog)show();});}),1);
     pane.Children.Add(label);
     if(available.Count==0)pane.Children.Add(Para("请先连接 VPN，然后刷新。"));
     foreach(var nic in available){string k=nic;pane.Children.Add(MarginOf(Choice(nic,"",()=>{v.Adapter=k;show();},k==v.Adapter),0,0,4,5));}
     pane.Children.Add(MarginOf(Para("仅选 VPN 自身的虚拟网卡。物理网卡不会自动提供 VPN 出口。绑定只控制拨号，DNS 仍沿用 Clash。",12,skin.Warm),0,6));
    }else{
     TextBox field;
     pane.Children.Add(Label("本机监听端口"));
     var row=Cols(130,-1);
     Put(row,Txt(v.IPv6?"[::1]  :":"127.0.0.1  :",14,skin.Sub,true));Put(row,Input(port,out field),1);
     field.TextChanged+=(o,e)=>port=field.Text.Trim();
     pane.Children.Add(row);
     var candidates=vpns.Suggested.Where(x=>!x.IsAdapter&&x.IPv6==v.IPv6).Select(x=>x.Port).Take(4).ToList();
     if(candidates.Count>0){
      var chips=Stack(true,Txt("候选端口",12,skin.Sub));
      foreach(int n in candidates){int value=n;chips.Children.Add(MarginOf(Btn(n.ToString(),()=>field.Text=value.ToString()),5));}
      pane.Children.Add(MarginOf(chips,0,9));
     }
     pane.Children.Add(MarginOf(Para("仅接入本机免认证代理。为避免 UDP 回落到其他线路，此出口会阻止匹配的公网 UDP，支持 TCP 的应用可使用该线路。",12),0,10));
    }
    var message=MarginOf(Para("测试和保存只验证选中的入口。HTTP 需支持本机回环。",12.5),0,9);
    Action parse=()=>{
     if(v.Kind!="direct")Util.Require(Int32.TryParse(port,out v.Port)&&v.Port>0&&v.Port<=65535,"输入 1 到 65535 的端口号。");
     if(old!=null&&!VpnBook.SameEndpoint(old,v))v.Binding="";
     else if(old!=null)v.Binding=old.Binding;
    };
    var test=Btn("测试连接",()=>{
     parse();message.Text="检测中…";message.Foreground=skin.Sub;
     var sample=Util.Clone(v);BackgroundJob(()=>Catalog.Test(sample,engine,true),s=>{message.Foreground=skin.Good;message.Text=s;},err=>{message.Foreground=skin.Red;message.Text=Util.Message(err);});
    },"pulse");
    pane.Children.Add(AlignLeft(MarginOf(test,0,16)));pane.Children.Add(message);
    var remove=old==null?null:Btn("移除",()=>{Util.Require(!plan.Uses(old.Key()),"还有应用或默认线路使用此出口，请先更换线路。");plan.Locals.Remove(old);Changed();});
    Dialog(old==null?"添加本地 VPN":"编辑本地 VPN",pane,remove,Btn("保存出口",()=>{
     parse();
     if(v.Name=="")v.Name=LocalDescription(v);
     Util.Require(v.Name.Length<=64&&!plan.Locals.Any(x=>x!=old&&Util.Same(x.Name,v.Name)),"请输入唯一的名称，最多 64 个字符。");
     Util.Require(!plan.Locals.Any(x=>x!=old&&VpnBook.SameEndpoint(x,v)),"该出口已接入，请编辑原记录。");
     var e=engine;
     WorkOnVpn("核对本机出口","正在验证接入方式与来源…",()=>{
      var live=Catalog.VerifyLocal(v,e);
      if(!live.IsAdapter)LocalProxy.Check(v,live.Pid);
      return live.Binding;
     },identity=>{
      v.Binding=identity;
      if(old==null)plan.Locals.Add(v);else plan.Locals[plan.Locals.IndexOf(old)]=v;
      Changed();
     },show);
    },"check",true),510);
   };show();
  }
  void Domains(){
   Put(header,Btn("添加域名",()=>EditDomain(null),"plus",true),2);
   var list=ListBody(PageRows("域名规则对所有应用生效，优先于应用规则。可只指定解析器，保留原有路由。DNS 策略仅对经过 Clash DNS 的请求有效。","globe"));
   if(plan.Domains.Count==0)Blank(list,"globe","按域名设置例外","例如让一个站点使用指定节点，或为它和子域名单独选择 DNS。","添加域名",()=>EditDomain(null));
   foreach(var d in plan.Domains.OrderBy(x=>x.Host)){
    string dnsLabel=d.Dns==""?"沿用原配置":(d.DnsViaRoute?"跟随线路  ·  ":d.Dns.StartsWith("https://",StringComparison.OrdinalIgnoreCase)?"加密  ·  ":"明文  ·  ")+d.Dns;
    list.Children.Add(MarginOf(Choice(d.Host+(d.Suffix?"  ·  含子域名":""),plan.Friendly(d.Target)+"    /    DNS   "+dnsLabel,()=>EditDomain(d),false,"globe"),0,0,4,7));
   }
  }
  internal void EditDomain(DomainRule old){
   var d=old==null?new DomainRule():Util.Clone(old);
   Action show=null;show=()=>{
    var pane=Stack(false);TextBox domain,dns;
    pane.Children.Add(Label("域名，例如 example.com"));pane.Children.Add(Input(d.Host,out domain));
    domain.TextChanged+=(o,e)=>d.Host=domain.Text;
    pane.Children.Add(MarginOf(CheckLine("包含子域名",d.Suffix,()=>{d.Suffix=!d.Suffix;show();}),0,8));
    pane.Children.Add(Label("优先线路"));
    bool canRoute=d.Target!="direct"&&d.Target!="reject"&&d.Target!="dns";
    pane.Children.Add(Choice(plan.Friendly(d.Target),Resolved(d.Target),()=>ChooseRoute(d.Target,v=>{d.Target=v;if(v=="direct"||v=="reject"||v=="dns")d.DnsViaRoute=false;show();},true,true,show)));
    pane.Children.Add(Label("DNS 解析器，可留空"));pane.Children.Add(Input(d.Dns,out dns));dns.TextChanged+=(o,e)=>d.Dns=dns.Text;
    var row=Stack(true);
    foreach(string s in new[]{"沿用原配置","1.1.1.1","8.8.8.8"}){
     var ip=s;row.Children.Add(MarginOf(Btn(s,()=>{d.Dns=ip=="沿用原配置"?"":"https://"+ip+"/dns-query";d.DnsViaRoute=d.Dns!=""&&canRoute;show();},null,false,32),0,0,6));
    }
    pane.Children.Add(MarginOf(row,0,8));
    if(canRoute)pane.Children.Add(MarginOf(CheckLine("加密 DNS 跟随优先线路",d.DnsViaRoute,()=>{d.DnsViaRoute=!d.DnsViaRoute;show();}),0,8));
    pane.Children.Add(MarginOf(Para("快捷选项使用 HTTPS。手动只填 IP 会产生明文 DNS。跟随线路需由 Clash 提供节点域名的引导解析，避免循环。",12.5,skin.Warm),0,9));
    Dialog("域名与 DNS",pane,old==null?null:Btn("移除",()=>{plan.Domains.Remove(old);Changed();}),Btn("保存规则",()=>{
     d.Host=Util.Domain(d.Host);d.Dns=Compiler.DnsValue(d.Dns);Util.Require(d.Target!="dns"||d.Dns!="","请指定 DNS 解析器。");
     if(d.DnsViaRoute)Compiler.RoutedDns(d,plan,engine);
     Util.Require(!plan.Domains.Any(x=>x!=old&&x.DnsKey()==d.DnsKey()),"该条规则已经存在。");
     if(old==null)plan.Domains.Add(d);else plan.Domains[plan.Domains.IndexOf(old)]=d;
     Changed();
    },"check",true),525);
   };show();
  }
  void RefreshConnections(){
    if(busy)return;busy=true;Footer();
    BackgroundJob(()=>Session.Open(),s=>{
     busy=false;
     if(session==null||s.Profile.Uid!=session.Profile.Uid||s.ScriptHash!=session.ScriptHash){Footer();Notify("订阅已变化，请使用左下角刷新重新载入。");return;}
     s.Engine.Rules.Clear();session=s;engine=s.Engine;Draw();
    },err=>{busy=false;Footer();Notify(Util.Message(err));});
  }
  void Connections(){
   Put(header,Btn("刷新连接",RefreshConnections,"refresh",true),2);
   var list=ListBody(PageRows("按专属终端入口或进程路径归属连接。刷新时读取快照，不持续监听，不记录浏览历史。","pulse"));
   if(offline){list.Children.Add(Para(problem,14,skin.Warm));return;}
   list.Children.Add(MarginOf(Para("Mihomo  "+engine.Version+"     /     "+engine.Mode+"     /     混合端口  "+engine.Port+"     /     TUN  "+(engine.Tun?"已开启":"未开启"),14,skin.Ink),5,4,0,5));
   if(Dirty())list.Children.Add(MarginOf(Para("当前方案尚未应用，下方展示的是实际连接。",12.5,skin.Warm),5,4));
   var index=new ProgramIndex(plan.Programs);
   var byApp=engine.Flows.ToLookup(f=>FlowOwner(f,index));
   foreach(var a in plan.Programs){
    var flows=byApp[a].ToList();
    list.Children.Add(Label(a.Name+"   ·   "+flows.Count+" 条连接"));
    string expected=a.Mode=="direct"?"直接连接":a.Mode=="rules"?plan.SitesSummary(a):Resolved(a.Target);
    list.Children.Add(MarginOf(Para((Dirty()?"待应用":"已配置")+"   /   "+ModeName(a.Mode)+"   /   "+expected,12.5,skin.Accent),0,0,6,7));
    if(flows.Count==0){list.Children.Add(Para("暂未检测到可识别的连接。打开应用并访问网络后刷新。"));continue;}
    foreach(var bucket in flows.GroupBy(f=>(f.Inbound==a.Inbound()?"专属终端  ·  ":"")+Path.GetFileName(f.Path)+"   ·   "+f.Rule+"   /   "+String.Join("  →  ",f.Chain.Select(Util.Clean)))){
     string label=bucket.Key;string desc=String.Join("   ·   ",bucket.Select(f=>f.Host).Where(x=>x!="").Distinct().Take(4));if(desc=="")desc="未提供主机名";
     var line=Stack(false,Txt(label,13.5,skin.Ink,true),MarginOf(Txt(desc,12.3,skin.Sub),0,5));line.ToolTip=label+"\n"+desc;
     var flow=bucket.First();string group=flow.Chain.FirstOrDefault();
     var key=a.Target=="default"?plan.Default:a.Target;
     if(!Dirty()&&a.Mode=="full"&&key.StartsWith("fixed:")&&!flow.Chain.Contains(Engine.RouteName(key)))
      line.Children.Add(MarginOf(Para("实际链路未包含固定节点。请检查已有连接、局域网和域名例外。",12.5,skin.Warm),0,5));
     if(flow.Chain.Length>1&&engine.Exits.ContainsKey(group)&&engine.Exits[group].IsGroup){
      string leaf=engine.Leaf(group);
      if(leaf!=""&&!flow.Chain.Contains(leaf))line.Children.Add(MarginOf(Para("此连接仍在旧线路上，当前策略已选 "+Util.Clean(leaf)+"。可在原应用重新连接。",12.5,skin.Warm),0,5));
     }
     list.Children.Add(MarginOf(Box(line,skin.Field,11,skin.Line,12),0,0,5,6));
    }
   }
   if(plan.Programs.Count==0)Blank(list,"pulse","还没有已选应用","请先在应用分流页选择需要检查的应用。");
  }
  ProgramRule FlowOwner(Flow f,ProgramIndex index){
   if(!String.IsNullOrEmpty(f.Inbound)&&f.Inbound.StartsWith("PureIP-CLI-",StringComparison.Ordinal))
    return plan.Programs.FirstOrDefault(a=>a.TerminalPort!=0&&a.Inbound()==f.Inbound);
   return index.Owner(f.Path);
  }
  void Yaml(ProgramRule selected=null){
   body.Children.Clear();
   while(header.Children.Count>1)header.Children.RemoveAt(1);
   string text="";bool valid=true;
   try{
    var layer=Compiler.Build(plan,engine,false);
    if(selected!=null)layer=layer.ForApp(selected);
    text=layer.Preview();
   }catch(Exception ex){valid=false;text=Util.Message(ex);}
   if(valid&&plan.Programs.Count>0){
    var pick=Btn(selected==null?"按应用查看":selected.Name,()=>{
     var list=Stack(false);
     list.Children.Add(Choice("全部增量","包含应用、域名、DNS 与本地出站",()=>{CloseDialog();Yaml();},selected==null,"code"));
     foreach(var a in plan.Programs){
      var app=a;
      list.Children.Add(MarginOf(Choice(a.Name,Via(a),()=>{CloseDialog();Yaml(app);},a==selected,"apps"),0,7,4));
     }
     Dialog("按应用查看",list,null,null,486);
    },"filter");
    pick.MaxWidth=195;Put(header,MarginOf(pick,0,0,10),1);
   }
   if(valid)Put(header,Btn("复制增量",()=>{Clipboard.SetText(text);Flash("已复制增量 YAML");},"copy",true),2);
   var view=PageRows(selected==null?"仅预览本方案的增量。含本机路径，分享前请脱敏。节点密钥和订阅地址不会显示。":"仅显示 "+selected.Name+" 的应用与终端规则，不含共享例外。应用时仍写入整个方案。","code");
   var field=new TextBox{Text=text,TextWrapping=TextWrapping.Wrap,AcceptsReturn=true,IsReadOnly=true,FontFamily=new FontFamily("Consolas,Microsoft YaHei UI"),FontSize=13,Foreground=valid?skin.Ink:skin.Red,VerticalContentAlignment=VerticalAlignment.Top,VerticalScrollBarVisibility=ScrollBarVisibility.Auto,Padding=new Thickness(5)};
   Put(view,Card(field,12),0,1);
  }
  void History(){
   Put(header,Btn("撤除托管规则",()=>Confirm("撤除配置器的规则","将当前方案置空，点击应用后恢复订阅原始脚本和规则。其他订阅不会改变。","载入空方案",()=>{plan=new Plan();Changed();}),"clock"),2);
   var list=ListBody(PageRows("每次应用前备份当前订阅的方案，保留最近 30 份。载入后可以先核对，再决定是否应用。","clock"));
   string[] files=session==null?new string[0]:session.History();
   if(files.Length==0)Blank(list,"clock","暂无历史备份","首次应用前将自动保存原方案，备份只保存在这台电脑上。");
   foreach(var path in files){
    try{
     var backup=Util.Read<Plan>(File.ReadAllText(path)).Upgrade();var when=File.GetLastWriteTime(path);
     list.Children.Add(MarginOf(Choice(when.ToString("yyyy-MM-dd   HH:mm:ss"),backup.Empty()?"原始订阅  ·  未添加规则":backup.Programs.Count+" 个应用    /    "+backup.Domains.Count+" 条域名    /    "+backup.Locals.Count+" 个本地出口",()=>Confirm("载入历史方案","将替换未应用的编辑。载入后先检查节点和应用路径，再点击应用规则。","载入方案",()=>{plan=backup;page=0;query="";filter="全部";Changed();}),false,"clock"),0,0,4,6));
    }catch{list.Children.Add(Para("无法读取 "+Path.GetFileName(path),12,skin.Red));}
   }
  }
 }
}

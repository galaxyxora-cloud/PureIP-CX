using System.Windows.Automation;
using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Input;
using System.Linq;
using System.IO;
using Microsoft.Win32;

namespace PureIP {
 internal partial class MainWindow {
  internal StackPanel appRows;
  int shown;
  ScrollViewer appScroll;
  List<ProgramRule> filtered;
  string ScopeText(){return plan.Scope=="keep"?"沿用 Clash 规则":plan.Scope=="list"?"应用白名单":"全局智能";}
  static string ModeName(string mode){return mode=="full"?"全局":mode=="direct"?"直连":mode=="smart"?"智能":mode=="rules"?"规则":"原规则";}
  string Via(ProgramRule app){
   if(app.Mode=="rules")return plan.SitesSummary(app);
   return app.Mode=="direct"?"直接连接":ModeName(app.Mode)+"  ·  "+plan.Friendly(app.Target);
  }
  Border SearchBox(string place,string initial,Action<string> changed,out TextBox input){
   var g=Cols(23,-1,25);
   Put(g,Art.Glyph("search",skin.Sub,18));
   var t=Put(g,new TextBox{Text=initial,FontSize=13.5,Margin=Space(6,0,0,0)},1);
   AutomationProperties.SetName(t,place);
   input=t;
   var hint=Put(g,MarginOf(Txt(place,13,skin.Sub),9),1);hint.IsHitTestVisible=false;
   var x=IconButton("close","清空搜索",()=>{t.Text="";t.Focus();},23);Put(g,x,2);
   Action update=()=>{hint.Visibility=t.Text==""?Visibility.Visible:Visibility.Collapsed;x.Visibility=t.Text==""?Visibility.Collapsed:Visibility.Visible;};
   update();t.TextChanged+=(o,e)=>{update();changed(t.Text);};
   var b=Box(g,skin.Field,11,skin.Line);b.Padding=Space(10,0,6,0);b.Height=38;
   t.GotKeyboardFocus+=(o,e)=>b.BorderBrush=skin.Accent;t.LostKeyboardFocus+=(o,e)=>b.BorderBrush=skin.Line;return b;
  }
  Border Segments(string[] labels,int active,Action<int> select,double size=66,double height=35){
   var line=Stack(true);
   for(int i=0;i<labels.Length;i++){
    bool chosen=i==active;int index=i;
    var b=ButtonOf(Txt(labels[i],13,chosen?skin.Accent:skin.Sub,chosen),()=>select(index),chosen?skin.Nav:null,height-6,size);
    b.Padding=new Thickness(0);AutomationProperties.SetName(b,labels[i]);line.Children.Add(b);
   }
   var box=Box(line,Skin.B(skin.Dark?"24000000":"0D0C4357"),12,null,3);box.VerticalAlignment=VerticalAlignment.Center;return box;
  }
  string Resolved(string key){
   if(key=="default")key=plan.Default;
   if(key=="follow")return engine.Main==""?"连接后自动识别":engine.Chain(engine.Main);
   if(key.StartsWith("fixed:"))return engine.Available(key)?"固定节点  ·  "+Util.Clean(Engine.RouteName(key)):"固定节点已失效，请重新选择";
   if(key.StartsWith("node:"))return engine.Available(key)?engine.Chain(Engine.RouteName(key)):"订阅中已不存在，请重选";
   if(key.StartsWith("local:")){var l=plan.Locals.Find(a=>a.Key()==key);return l==null?"找不到本地出口":l.Address();}
   return plan.Friendly(key);
  }
  string ExitName(string key){
   if(key=="default")key=plan.Default;
   return engine.Resolve(key);
  }
  static string Region(string raw){
   if(String.IsNullOrEmpty(raw))return "";
   var match=System.Text.RegularExpressions.Regex.Match(raw,@"\[([A-Z]{2})\]");
   if(match.Success)return match.Groups[1].Value;
   for(int i=0;i+3<raw.Length;i++){
    if(raw[i]=='\ud83c'&&raw[i+2]=='\ud83c'&&raw[i+1]>='\udde6'&&raw[i+1]<='\uddff'&&raw[i+3]>='\udde6'&&raw[i+3]<='\uddff')return new string(new[]{(char)('A'+raw[i+1]-'\udde6'),(char)('A'+raw[i+3]-'\udde6')});
   }
   string[] rules={"JP,日本,东京,大阪,Tokyo,Osaka","SG,新加坡,狮城,Singapore","US,美国,洛杉矶,纽约,San Jose,Santa Clara,Los Angeles","GB,英国,London","DE,德国,Frankfurt","HK,香港,Hong Kong","TW,台湾,台北","KR,韩国,首尔,Seoul","FR,法国,Paris","AU,澳洲,澳大利亚","CA,加拿大","IN,印度","CN,中国大陆"};
   foreach(var entry in rules){var s=entry.Split(',');if(s.Skip(1).Any(n=>raw.IndexOf(n,StringComparison.OrdinalIgnoreCase)>=0))return s[0];}
   return "";
  }
  FrameworkElement Country(string code){
   if(code=="")return Art.Glyph("globe",skin.Sub,16);
   if(code=="JP"||code=="US"){
    var f=new Grid{Width=21,Height=14,Background=Brushes.White,ClipToBounds=true};
    if(code=="JP")Put(f,Dot(Skin.B("C6193F"),8));
    else{
     for(int i=0;i<7;i++)Put(f,new Border{Height=1.15,Margin=Space(0,i*2.14),VerticalAlignment=VerticalAlignment.Top,Background=Skin.B("C34453")});
     var union=new Grid{Width=9,Height=7.5,Background=Skin.B("37549A"),HorizontalAlignment=HorizontalAlignment.Left,VerticalAlignment=VerticalAlignment.Top};
     for(int i=0;i<8;i++)Put(union,new Border{Width=1,Height=1,Background=Brushes.White,VerticalAlignment=VerticalAlignment.Top,HorizontalAlignment=HorizontalAlignment.Left,Margin=Space(1+(i%4)*2,1.5+(i/4)*3)});
     Put(f,union);
    }
    var flag=Box(f,Brushes.White,2,Skin.B("BBC8D4"));flag.HorizontalAlignment=HorizontalAlignment.Left;flag.VerticalAlignment=VerticalAlignment.Center;flag.ToolTip=code+"  ·  节点名称中的地区";return flag;
   }
   var badge=Box(Txt(code,10,skin.Sub,true),skin.Header,4);badge.Padding=Space(4,2,4,2);badge.HorizontalAlignment=HorizontalAlignment.Left;badge.VerticalAlignment=VerticalAlignment.Center;
   badge.ToolTip="节点名称中的地区";return badge;
  }
  string NodeText(string key){
   string selected=key=="default"?plan.Default:key;
   if(selected.StartsWith("fixed:")&&!engine.Available(selected))return "固定节点已失效";
   var n=ExitName(key);
   if(n.StartsWith("local:"))return plan.Friendly(n);
   if(String.IsNullOrEmpty(n))return engine.Main==""?"尚未连接":"自动分配";
   if(n=="DIRECT")return "直连";if(n=="REJECT")return "拒绝";
   if(!engine.Exits.ContainsKey(n))return "线路已失效";
   return System.Text.RegularExpressions.Regex.Replace(Util.Clean(n),@"^\[[A-Z]{2}\]\s*","").Trim();
  }
  Border DefaultStrip(){
   var row=Cols(38,-1,0,0);
   var logo=Box(Art.Glyph("route",skin.Accent,19),skin.Nav,11);logo.Height=36;logo.Width=36;Put(row,logo);
   string key=plan.Default;var raw=ExitName(key);string label=key=="follow"?"跟随 Clash":key.StartsWith("local:")?"本地 VPN":key.StartsWith("node:")&&engine.Exits.ContainsKey(key.Substring(5))&&engine.Exits[key.Substring(5)].IsGroup?plan.Friendly(key):"固定节点";
   var details=Stack(false,Txt("默认线路   /   "+label,11.8,skin.Sub));
   var route=Cols(29,-1);Put(route,Country(Region(raw)));
   var path=Put(route,Txt(NodeText(key),14,skin.Ink,true),1);path.ToolTip=Resolved(key);
   details.Children.Add(MarginOf(route,0,3));Put(row,MarginOf(details,11,0,14),1);
   var probe=Btn(Measurement(key)??"IP 纯净度",()=>CheckExit(key),"shield",false,33);
   probe.MaxWidth=Width<975?151:208;probe.ToolTip="检查出口 IP、地区与纯净度";probe.Padding=Space(11,1,11,1);
   Put(row,MarginOf(probe,0,0,9),2);
   var choose=ButtonOf(Stack(true,Txt("快速切换",13,skin.Accent,true),MarginOf(Art.Glyph("down",skin.Accent,13),7)),()=>ChooseRoute(plan.Default,k=>{plan.Default=k;Changed();},false,false),skin.Nav,33);
   Put(row,choose,3);
   var strip=Box(row,skin.Card,14,skin.Edge);strip.Padding=Space(14,0,12,0);return strip;
  }
  Grid groups;
  StackPanel activeRows;
  List<ProgramRule> activeList;
  int activeShown;
  ScrollViewer activeScroll;
  TextBlock otherCount,activeCount;
  Border activeCard;
  Grid otherSection,activeSection;
  void Applications(){
   if(plan.Scope!="keep")Put(header,MarginOf(Btn(ScopeText(),Scope,"filter",false,33),0,0,9),1);
   Put(header,MarginOf(Btn("终端代理",ShowTerminals,"terminal",false,35),0,0,10),2);
   Put(header,Btn("添加应用",PickExe,"plus",true,35),3);
   var g=Put(body,Rows(Height<640?53:62,Height<640?48:58,-1));
   Put(g,DefaultStrip());
   var controls=Put(g,Cols(-1,0,42),0,1);TextBox search;
   var s=SearchBox("搜索应用或路径",query,v=>{query=v;FilterRows();},out search);s.Height=34;
   Put(controls,MarginOf(s,0,0,12));
   string[] labels={"全部","运行中","已配置","用户应用","系统应用"};
   Put(controls,Segments(labels,Array.IndexOf(labels,filter),i=>{filter=labels[i];if(filter=="运行中"){running=Catalog.RunningPaths();foreground=Catalog.WindowApps();}Draw();},Width<985?59:68,34),1);
   var scan=Put(controls,Right(IconButton("refresh","重新扫描应用和进程",Rescan,34,skin.Card)),2);scan.BorderBrush=skin.Edge;scan.BorderThickness=new Thickness(1);
   groups=Put(g,Rows(0,-1),0,2);
   activeSection=Put(groups,Rows(36,0));
   var head=Put(activeSection,Cols(-1,0,0));
   activeCount=Put(head,Txt("",14,skin.Ink,true));
   if(initialPreset&&!Edited()&&!offline)Put(head,ButtonOf(Stack(true,Txt("启用全部预设",12.5,skin.Accent,true),Art.Glyph("next",skin.Accent,14)),ConfirmApply,null,29),2);
   else if(engine.Mode!="rule"||!engine.Tun)Put(head,Txt(offline?"内核未连接":engine.Mode!="rule"?"需要规则模式":"TUN 未开启",12,skin.Warm),2);
   else Put(head,Txt("全局仅作用于本应用   ·   规则按域名匹配",12,skin.Sub),2);
   activeRows=new StackPanel();activeScroll=Scroll(activeRows);
   activeScroll.ScrollChanged+=(o,e)=>{if(o==activeScroll&&(e.VerticalChange>0||e.ViewportHeightChange>0)&&activeScroll.ScrollableHeight-e.VerticalOffset<150)MoreActive();};
   activeCard=Put(activeSection,Box(activeScroll,skin.Card,14,skin.Edge),0,1);
   otherSection=Put(groups,Rows(43,-1),0,1);
   otherCount=Put(otherSection,Txt("",13,skin.Sub,true));
   appRows=new StackPanel();appScroll=Scroll(appRows);Put(otherSection,appScroll,0,1);
   appScroll.ScrollChanged+=(o,e)=>{if(o==appScroll&&(e.VerticalChange>0||e.ViewportHeightChange>0)&&appScroll.ScrollableHeight-e.VerticalOffset<180)MoreRows();};
   groups.SizeChanged+=(o,e)=>{if(o==groups)FitGroups();};
   FilterRows();
  }
  void FitGroups(){
   if(groups==null||activeCard==null||activeRows==null||filtered==null)return;
   double height=groups.ActualHeight;
   if(height<=0)height=Math.Max(275,Height-260);
   double reserved=filtered.Count>0&&filter!="已配置"?Math.Min(160,Math.Max(89,height*0.30)):0;
   activeCard.MaxHeight=Math.Max(54,height-37-reserved);
  }
  void FilterRows(){
   if(appRows==null)return;
   IndexPrograms();string terms=query.Trim();
   var selected=new HashSet<string>(plan.Programs.SelectMany(x=>x.Helpers.Concat(new[]{x.Path})),StringComparer.OrdinalIgnoreCase);
   Func<ProgramRule,bool> visible=a=>(filter=="全部"||filter=="已配置"&&plan.Programs.Contains(a)||filter=="运行中"&&IsRunning(a)||filter=="用户应用"&&!a.SystemApp||filter=="系统应用"&&a.SystemApp)&&(terms==""||(a.Name+" "+a.Path).IndexOf(terms,StringComparison.OrdinalIgnoreCase)>=0||a.Helpers.Any(x=>x.IndexOf(terms,StringComparison.OrdinalIgnoreCase)>=0));
   var active=plan.Programs.Where(visible).ToList();
   filtered=inventory.Where(a=>!selected.Contains(a.Path)&&!plan.Programs.Any(p=>a.Preset!=""&&a.Preset==p.Preset)&&visible(a)).OrderByDescending(a=>a.Preset!="").ThenByDescending(a=>foreground.Contains(a.Path)).ThenByDescending(a=>Catalog.Prominent(a)).ThenByDescending(a=>IsRunning(a)).ToList();
   bool first=initialPreset&&!Edited();
   activeCount.Text=(first?"独立分流预设":Edited()?"独立分流 · 待应用":"已启用独立分流")+"  ("+active.Count+")";
   activeCount.ToolTip=first?"点击一个应用的模式只启用该应用。":"点击已选模式可移除规则，点击「规则」可编辑专属域名。";
   activeRows.Children.Clear();activeScroll.ScrollToTop();
   activeList=active;activeShown=0;MoreActive();
   activeSection.Visibility=active.Count==0?Visibility.Collapsed:Visibility.Visible;
   otherCount.Text="未单独配置  ("+filtered.Count+")  ·  "+(plan.Scope=="keep"?"沿用 Clash 规则":plan.Scope=="list"?"默认直连":"默认智能分流");
   otherSection.Visibility=filtered.Count==0&&active.Count>0?Visibility.Collapsed:Visibility.Visible;
   if(filtered.Count==0)otherCount.Text="";
   shown=0;appRows.Children.Clear();appScroll.ScrollToTop();
   if(filtered.Count==0&&active.Count==0)appRows.Children.Add(MarginOf(Txt("没有匹配的应用，可手动选择 .exe 文件。",13,skin.Sub),20,25));
   FitGroups();MoreRows();
  }
  void MoreActive(){
   if(activeList==null)return;
   int end=Math.Min(activeList.Count,activeShown+Math.Max(10,(int)(activeScroll.ActualHeight/61.0)+3));
   for(;activeShown<end;activeShown++)activeRows.Children.Add(ApplicationRow(activeList[activeShown]));
  }
  void MoreRows(){
   if(filtered==null)return;
   int end=Math.Min(filtered.Count,shown+Math.Max(9,(int)(appScroll.ActualHeight/46.0)+2));
   for(;shown<end;shown++)appRows.Children.Add(ApplicationRow(filtered[shown]));
  }
  FrameworkElement ApplicationRow(ProgramRule a){
   bool active=plan.Programs.Contains(a),live=IsRunning(a);
   bool compact=Width<985;
   var row=Cols(-1.04,-1.1,compact?183:212,30);row.Height=active?64:47;
   var left=Cols(active?38:31,-1);
   var icon=new Grid{Width=active?34:28,Height=active?34:28,VerticalAlignment=VerticalAlignment.Center};
   var mark=Put(icon,Box(Art.AppIcon(a,skin,active?29:23),skin.Dark?Skin.B("F1F5F9"):Brushes.Transparent,9));
   if(live){
    var dot=Box(Dot(Skin.B("19BD79"),8),active?skin.Card:skin.Base,7,null,1.5);
    dot.VerticalAlignment=VerticalAlignment.Bottom;dot.HorizontalAlignment=HorizontalAlignment.Right;dot.Margin=Space(0,0,-2,-1);Put(icon,dot);
   }
   Put(left,icon);
   string file=a.Path==""?"chrome.exe · 标准路径":Path.GetFileName(a.Path)+(a.Children?Width<985?" · 子进程":"  ·  含子进程":"");
   if(a.Helpers.Count>0)file+="  +"+a.Helpers.Count;
   var title=Stack(false,Txt(a.Name,active?14:13.5,skin.Ink,active));
   if(active){
    var desc=Cols(-1,0);
    string scope=(a.Children&&a.Path!=""?"含子进程":"")+(a.Helpers.Count>0?" +"+a.Helpers.Count:"");
    if(a.TerminalPort!=0)scope="终端 "+a.TerminalPort;
    Put(desc,Txt(a.Path==""?"chrome.exe · 标准路径":Path.GetFileName(a.Path),11.7,skin.Sub));
    if(scope!=""){
     desc.HorizontalAlignment=HorizontalAlignment.Left;
     Put(desc,Txt("  ·  "+scope,11.7,skin.Sub),1);
    }
    desc.ToolTip=file;
    title.Children.Add(MarginOf(desc,0,2));
   }
   Put(left,MarginOf(title,10,0,8),1);
   var name=ButtonOf(left,()=>EditApp(a),null,active?52:41,0,(live?"运行中  ·  ":"")+(a.Path==""?"未检测到 Chrome，可点击定位程序。":a.Path));
   name.HorizontalContentAlignment=HorizontalAlignment.Stretch;name.Padding=new Thickness(0);Put(row,MarginOf(name,0,0,8));
   if(!active){
    var owner=owners.Owner(a.Path);
    var actions=Cols(-1,0);
    if(owner!=null||live)Put(actions,MarginOf(Txt(owner!=null?"随 "+owner.Name:"运行中",11.8,owner!=null?skin.Accent:skin.Sub),8,0,4));
    var pin=ButtonOf(Stack(true,Art.Glyph("route",skin.Accent,14),MarginOf(Txt("选线路",12.3,skin.Accent,true),6),MarginOf(Art.Glyph("down",skin.Accent,12),5)),()=>{
     ChooseRoute("choose",k=>{var v=Enable(a);v.Mode="full";v.Target=k;AppChanged(v);},true,false);
    },skin.Soft,29,0,"为 "+a.Name+" 选择固定节点、策略组或本地 VPN");
    AutomationProperties.SetName(pin,a.Name+" 选线路");pin.Padding=Space(9,0,9,0);
    Put(actions,pin,1);Put(row,MarginOf(actions,0,0,18),1);
   }else if(a.Mode=="rules"){
    var rules=Cols(26,-1,17);
    Put(rules,Art.Glyph("filter",skin.Accent,16));
    Put(rules,Stack(false,Txt(a.Sites.Count+" 条专属规则",13,skin.Ink,true),Txt("其他 · "+plan.Friendly(a.Fallback),11.6,skin.Sub)),1);
    Put(rules,Art.Glyph("next",skin.Sub,14),2);
    var edit=ButtonOf(rules,()=>ChooseSites(a),skin.Card,44,0,a.Name+" 专属规则");
    edit.HorizontalContentAlignment=HorizontalAlignment.Stretch;edit.BorderBrush=skin.Edge;edit.BorderThickness=new Thickness(1);
    Put(row,MarginOf(edit,0,0,12),1);
   }else if(a.Mode=="direct"){
    var direct=Stack(true,Art.Glyph("direct",skin.Sub,15),MarginOf(Txt("本地网卡直出",13,skin.Sub),7));
    direct.ToolTip="经 Clash DIRECT 交由系统路由，系统 VPN 仍可能影响出口。";Put(row,MarginOf(direct,9),1);
   }else{
    string key=a.Target;string raw=ExitName(key);string ip=Measurement(key);
    var dest=Cols(29,-1,16);Put(dest,Country(Region(raw)));
    var names=Stack(false,Txt(NodeText(key),13,skin.Ink,true));
    string sub=key=="default"?plan.Friendly(plan.Default):key=="follow"?"跟随 Clash":key.StartsWith("local:")?"本地 VPN":key.StartsWith("fixed:")?"固定节点":engine.Exits.ContainsKey(Engine.RouteName(key))&&engine.Exits[Engine.RouteName(key)].IsGroup?plan.Friendly(key):"固定节点";
    if(key.StartsWith("fixed:")&&!engine.Available(key))sub=Util.Clean(Engine.RouteName(key));
    if(ip!=null&&key.StartsWith("fixed:"))ip="固定 · "+ip;
    names.Children.Add(MarginOf(Txt(ip!=null?ip:sub,11.6,ip!=null?skin.Accent:skin.Sub),0,1));Put(dest,MarginOf(names,1,0,5),1);
    Put(dest,Art.Glyph("down",skin.Sub,15),2);
    var pick=ButtonOf(dest,()=>ChooseRoute(a.Target,k=>{a.Target=k;AppChanged(a);},true,false),skin.Card,43,0,Resolved(key));
    pick.Padding=Space(9,0,8);pick.HorizontalContentAlignment=HorizontalAlignment.Stretch;pick.BorderBrush=skin.Edge;pick.BorderThickness=new Thickness(1);
    AutomationProperties.SetName(pick,a.Name+" 出站线路");
    var box=Cols(-1,31);
    Put(box,pick);Put(box,IconButton("shield","检测 "+a.Name+" 的出口 IP 与纯净度",()=>CheckExit(key),28),1);Put(row,MarginOf(box,0,0,8),1);
   }
   string[] labels={"直连","智能","全局","规则"};string[] modes={"direct","smart","full","rules"};
   var panel=Stack(true);
   for(int i=0;i<labels.Length;i++){
    string m=modes[i];bool on=active&&a.Mode==m;
    var b=ButtonOf(Txt(labels[i],12.8,on?skin.Accent:skin.Sub,on),()=>{
     if(m=="rules"){ChooseSites(a);return;}
     if(on&&!initialPreset){plan.Programs.Remove(a);Changed();}
     else{var app=Enable(a);app.Mode=m;AppChanged(app);}
    },on?skin.Strong:null,28,compact?42:49,on&&!initialPreset&&m!="rules"?"取消此应用的分流规则":new[]{"此应用直连","国内优先直连，其他走指定线路","仅此应用的公网请求使用指定线路","按域名单独选择节点或策略组，并设置其他请求的线路"}[i]);
    if(on){b.BorderBrush=skin.Edge;b.BorderThickness=new Thickness(1);}
    AutomationProperties.SetName(b,a.Name+" "+labels[i]);b.Padding=new Thickness(0);panel.Children.Add(b);
   }
   var seg=Box(panel,active?skin.Header:Brushes.Transparent,11,null,3);seg.HorizontalAlignment=HorizontalAlignment.Left;seg.VerticalAlignment=VerticalAlignment.Center;
   Put(row,seg,2);Put(row,IconButton("more","编辑 "+a.Name,()=>EditApp(a),28),3);
   var bg=new Grid();Put(bg,MarginOf(row,15,0,11));Put(bg,MarginOf(Separator(),16,0,14));return bg;
  }
  // Presets are suggestions. Editing one application on a fresh profile
  // starts an independent draft, without activating untouched suggestions.
  void DropPresets(ProgramRule selected=null){
   if(initialPreset){
    var suggestions=Util.Read<Plan>(initialPlan).Programs;
    plan.Programs.RemoveAll(a=>a!=selected&&suggestions.Any(old=>old.Preset!=""&&old.Id==a.Id&&Util.J(old)==Util.J(a)));
    initialPreset=false;initialPlan=baseline;
   }
  }
  void AppChanged(ProgramRule selected){
   DropPresets(selected);Changed();
  }
  ProgramRule Enable(ProgramRule a){
   if(plan.Programs.Contains(a))return a;
   var v=Util.Clone(a);if(v.Mode=="off")v.Mode="full";plan.Programs.Insert(0,v);return v;
  }
  void Rescan(){
   if(busy)return;busy=true;Footer();
   BackgroundJob(()=>{var paths=Catalog.RunningPaths();return new{paths,items=Catalog.Scan(paths),front=Catalog.WindowApps()};},v=>{inventory=v.items;running=v.paths;foreground=v.front;busy=false;Draw();Flash("扫描完成，共发现 "+inventory.Count+" 个应用");},err=>{busy=false;Footer();Notify(Util.Message(err));});
  }
  string FilePicker(){
   var p=new OpenFileDialog{Filter="应用程序 (*.exe)|*.exe",Title="选择本机应用程序",CheckFileExists=true,Multiselect=false};
   if(p.ShowDialog(this)!=true)return null;
   var path=Catalog.Executable(p.FileName);
   Util.Require(!String.IsNullOrEmpty(path)&&!Catalog.Blocked(path),"请选择本机磁盘上的应用，不能选择代理内核或关键系统进程。");return path;
  }
  void PickExe(){
   string file=FilePicker();if(file==null)return;
   var a=plan.Programs.Concat(inventory).FirstOrDefault(x=>Util.Same(x.Path,file)||x.Preset=="chrome"&&x.Path==""&&Util.Same(Path.GetFileName(file),"chrome.exe"));
   if(a==null)a=new ProgramRule{Name=Path.GetFileNameWithoutExtension(file),Path=file};
   EditApp(a,file);
  }
  void EditApp(ProgramRule original,string initial=null){
   var a=Util.Clone(original);bool was=plan.Programs.Contains(original);
   if(a.Mode=="off")a.Mode="full";
   if(initial!=null)a.Path=initial;
   Action show=null;show=()=>{
    var view=Stack(false);
    var icons=Cols(52,-1,0);Put(icons,Art.AppIcon(a,skin,35));
    Put(icons,MarginOf(Para(a.Path==""?"未检测到 Chrome。仅匹配标准安装目录，便携版请定位程序。":a.Path),4,0,10),1);
    Put(icons,Btn("定位",()=>{var file=FilePicker();if(file!=null){a.Path=file;a.Children=a.Children&&Catalog.SafeFolder(file);show();}}),2);
    view.Children.Add(icons);
    view.Children.Add(Label("分流方式"));
    var modes=new[]{"direct","smart","full","rules"};
    Action sites=()=>SiteRules(a,edited=>{a=edited;show();},show);
    view.Children.Add(AlignLeft(Segments(new[]{"直连","智能","全局","规则"},Array.IndexOf(modes,a.Mode),i=>{if(i==3){sites();return;}a.Mode=modes[i];show();},92,39)));
    if(a.Mode=="rules"){
     view.Children.Add(MarginOf(Choice("应用专属规则",Via(a),sites,false,"filter"),0,9));
    }else if(a.Mode!="direct"){
     view.Children.Add(Label("出站线路"));
     view.Children.Add(Choice(plan.Friendly(a.Target),Resolved(a.Target),()=>ChooseRoute(a.Target,v=>{a.Target=v;show();},true,false,show)));
    }
    AppTerminal(view,a,show);
    view.Children.Add(Label("进程范围"));
    view.Children.Add(CheckLine("同时覆盖安装目录中的子进程",a.Children,()=>{
     if(!a.Children&&a.Path!=""&&!Catalog.SafeFolder(a.Path))throw new InvalidOperationException("共用目录无法整体分流，请单独添加需要的程序。");
     a.Children=!a.Children;show();
    }));
    view.Children.Add(MarginOf(Para(a.Children?"覆盖专属安装目录及子目录内的所有 EXE。单独配置的应用优先。":"同一路径的所有实例使用同一规则。可另选专属辅助程序。",12),0,6));
    view.Children.Add(MarginOf(Choice("检查子进程",a.Helpers.Count==0?"查看运行中的助手，按需关联其他路径":"已关联 "+a.Helpers.Count+" 个辅助程序，随主应用切换",()=>InspectHelpers(a,show),false,"layers"),0,11));
    var save=Btn("加入方案",()=>{
     if(a.Preset!=""&&a.Path!="")Util.Require(Util.Same(Path.GetFileName(a.Path),a.Preset+".exe"),"请为预设选择正确的 "+a.Preset+".exe。其他应用请使用“添加应用”。");
     Compiler.ValidateApps(plan.Programs.Where(x=>x!=original).Concat(new[]{a}),false);
     if(was)plan.Programs[plan.Programs.IndexOf(original)]=a;else plan.Programs.Insert(0,a);
     if(!inventory.Any(x=>Util.Same(x.Path,a.Path))){var known=Util.Clone(a);known.Mode="off";known.Target="default";known.Helpers.Clear();known.Sites.Clear();known.Fallback="direct";known.TerminalPort=0;inventory.Add(known);}
     query="";filter="已配置";AppChanged(a);
    },"check",true);
    Dialog(a.Name,view,was?Btn("移除规则",()=>{plan.Programs.Remove(original);Changed();}):null,save);
   };show();
  }
  void Scope(){
   var box=Stack(false);var keys=new[]{"keep","list","all"};var labels=new[]{"沿用 Clash 规则","应用白名单","全局智能"};
   var descriptions=new[]{"仅覆盖已配置项，其他流量继续使用订阅的原规则。","除已选应用和域名规则外，其余应用将直连。","保留应用与域名规则，其余应用国内优先直连，其他走默认线路。"};
   for(int i=0;i<3;i++){string key=keys[i];box.Children.Add(MarginOf(Choice(labels[i],descriptions[i],()=>{plan.Scope=key;Changed();},plan.Scope==key),0,0,0,9));}
   Dialog("分流范围",box,null,Btn("完成",CloseDialog));
  }
 }
}

using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Input;
using System.Linq;
using System.IO;
using System.Text.RegularExpressions;
namespace PureIP {
 internal partial class MainWindow {
  Action dialogBack;
  internal void CloseDialog(){
   if(dialog!=null)root.Children.Remove(dialog);
   dialog=null;dialogBack=null;layout.IsEnabled=true;
  }
  void Back(){var action=dialogBack;CloseDialog();if(action!=null)action();}
  TextBlock Label(string caption){return MarginOf(Txt(caption,13,skin.Sub,true),0,19,0,9);}
  static T AlignLeft<T>(T element) where T:FrameworkElement{element.HorizontalAlignment=HorizontalAlignment.Left;return element;}
  static T Right<T>(T element) where T:FrameworkElement{element.HorizontalAlignment=HorizontalAlignment.Right;return element;}
  void Dialog(string caption,FrameworkElement content,Button other,Button primary,double width=515,Action back=null,bool scroll=true){
   CloseDialog();layout.IsEnabled=false;dialogBack=back;
   dialog=Put(root,new Grid{Background=Skin.B("66041524")});
   var grid=Rows(47,-1,60);
   var head=Put(grid,Cols(-1,34));
   Put(head,Txt(caption,19,skin.Ink,true));Put(head,IconButton("close","关闭",Back),1);
   Put(grid,MarginOf(scroll?(FrameworkElement)Scroll(content):content,0,8,0,8),0,1);
   var commands=Put(grid,Cols(-1,0,0),0,2);
   if(other!=null)Put(commands,AlignLeft(other));
   if(primary==null&&caption=="选择出站线路")Put(commands,Para("手动测速会访问 Google 204 测试页，不代表地区资格。",12));
   if(primary!=null){
    if((string)primary.Tag!="only"&&AutomationPropertiesName(primary)!="完成")Put(commands,MarginOf(Btn("取消",Back),0,0,10),1);
    Put(commands,primary,2);
   }else Put(commands,Btn("返回",Back),2);
   var b=Box(grid,skin.Surface,21,skin.Edge);
   b.Padding=Space(23,10,23,7);b.Width=width;b.VerticalAlignment=VerticalAlignment.Center;
   b.MaxHeight=Math.Max(380,ActualHeight>0?ActualHeight-54:Height-54);
   Put(dialog,b);KeyboardNavigation.SetTabNavigation(dialog,KeyboardNavigationMode.Cycle);
  }
  static string AutomationPropertiesName(Button b){return System.Windows.Automation.AutomationProperties.GetName(b);}
  void Notify(string msg){
   var prior=dialog;Action previousBack=dialogBack;
   Dialog("提示",Para(msg,14,skin.Ink),null,Btn("完成",Back,null,true),460,prior==null?null:(Action)(()=>{dialog=prior;dialogBack=previousBack;layout.IsEnabled=false;root.Children.Add(dialog);}));
  }
  void Confirm(string title,string text,string label,Action next){
   Dialog(title,Para(text,14,skin.Ink),null,Btn(label,()=>{CloseDialog();next();},null,true),480);
  }
  Border Input(string text,out TextBox box){
   box=new TextBox{Text=text??"",FontSize=14};var border=Box(box,skin.Field,10,skin.Line);border.Height=39;border.Padding=Space(11,0,11,0);
   box.GotKeyboardFocus+=(o,e)=>border.BorderBrush=skin.Accent;box.LostKeyboardFocus+=(o,e)=>border.BorderBrush=skin.Line;return border;
  }
  Button Choice(string title,string desc,Action action,bool selected=false,string icon=null){
   var row=Cols(icon==null?0:35,-1,23);
   if(icon!=null)Put(row,Art.Glyph(icon,skin.Accent,19));
   var names=Stack(false,Txt(title,14,selected?skin.Accent:skin.Ink,true));
   if(!String.IsNullOrEmpty(desc))names.Children.Add(MarginOf(Txt(desc,12.2,skin.Sub),0,3));
   Put(row,MarginOf(names,0,0,9),1);
   Put(row,Art.Glyph(selected?"check":"next",selected?skin.Accent:skin.Sub,16),2);
   var b=ButtonOf(row,action,selected?skin.Soft:skin.Field,String.IsNullOrEmpty(desc)?42:60);
   b.ToolTip=title+(String.IsNullOrEmpty(desc)?"":"\n"+desc);b.Padding=Space(12,0,10,0);b.BorderThickness=new Thickness(1);b.BorderBrush=selected?skin.Accent:skin.Line;
   b.HorizontalContentAlignment=HorizontalAlignment.Stretch;return b;
  }
  Button CheckLine(string label,bool on,Action next){
   var row=Cols(-1,45);Put(row,Txt(label,14,skin.Ink,true));
   var dot=Dot(Brushes.White,18);dot.HorizontalAlignment=on?HorizontalAlignment.Right:HorizontalAlignment.Left;
   var toggle=Box(dot,on?skin.Button:Skin.B("8093A1AF"),14,null,3);toggle.Width=41;toggle.Height=24;Put(row,toggle,1);
   var b=ButtonOf(row,next,null,34);System.Windows.Automation.AutomationProperties.SetName(b,label);b.Padding=new Thickness(0);b.HorizontalContentAlignment=HorizontalAlignment.Stretch;return b;
  }
  void Ping(Exit route,Button action){
   if(session==null||!action.IsEnabled)return;
   var current=session;
   action.Content=Txt("检测中",12,skin.Sub);action.IsEnabled=false;
   BackgroundJob(()=>{
    current.Profile.Check();var y=Profile.Text(current.Profile.Config);
    Util.Require(Util.Hash(y)==current.ConfigHash,"请先刷新订阅。");
    return new Control(y).Latency(route.Name);
   },ms=>{
    route.Delay=ms;action.IsEnabled=true;
    action.Content=Txt(ms>0?ms+" ms":"无响应",12,ms>0?skin.Good:skin.Warm,true);
   },err=>{
    route.Delay=0;action.IsEnabled=true;action.Content=Txt("未通过",12,skin.Warm,true);
    action.ToolTip="未收到预期响应，请检查订阅或尝试其他线路。";
   });
  }
  internal void ChooseRoute(string key,Action<string> picked,bool inherit,bool domain,Action back=null,bool site=false){
   bool pinOnly=key=="fixed:";
   int tab=key.StartsWith("local:")?3:key.StartsWith("fixed:")||key=="choose"?2:key.StartsWith("node:")?(engine.Exits.ContainsKey(key.Substring(5))&&engine.Exits[key.Substring(5)].IsGroup?1:2):0;
   var view=Rows(47,49,-1);view.Height=Math.Min(418,Math.Max(290,ActualHeight-250));
   var list=new StackPanel();var scroll=Scroll(list);Put(view,scroll,0,2);
   string text="";
   var pending=new Queue<Action>();
   Action more=()=>{for(int i=0;i<12&&pending.Count>0;i++)pending.Dequeue()();};
   scroll.ScrollChanged+=(o,e)=>{if(o==scroll&&e.VerticalChange>0&&scroll.ScrollableHeight-scroll.VerticalOffset<120)more();};
   Action render=()=>{
    list.Children.Clear();pending.Clear();
    Action<string,string,string,string> add=(id,name,desc,icon)=>{
     if(text!=""&&(name+" "+id+" "+desc).IndexOf(text,StringComparison.OrdinalIgnoreCase)<0)return;
     pending.Enqueue(()=>{
     var item=Choice(name,desc,()=>{CloseDialog();picked(id);},id==key||id.StartsWith("fixed:")&&key=="node:"+Engine.RouteName(id),icon);
     Exit target;
     if(engine.Exits.TryGetValue(Engine.RouteName(id),out target)){
      var row=Cols(-1,76);Put(row,item);
      Button test=null;test=ButtonOf(Txt("测速",12.5,skin.Accent,true),()=>Ping(target,test),skin.Soft,36,68,"用本节点访问 Google 的 gstatic 204 测试页，仅测连通性。");
      test.Padding=Space(2);Put(row,Right(test),1);
      list.Children.Add(MarginOf(row,0,0,5,6));
     }else list.Children.Add(MarginOf(item,0,0,5,6));
     });
    };
    if(tab==0){
     if(inherit)add("default","使用默认线路",Resolved("default"),"layers");
     add("follow","跟随 Clash",Resolved("follow"),"link");
     if(domain){add("direct","直接连接","此域名不使用代理","arrow");add("reject","拦截","拒绝此域名的连接","shield");if(!site)add("dns","仅设置 DNS","继续使用原分流规则","globe");}
    }
    if(tab==1||tab==2||tab==0&&text!=""){
     foreach(var e in engine.Exits.Values.Where(a=>a.Selectable()&&(tab==0||a.IsGroup==(tab==1))).OrderByDescending(x=>x.IsGroup).ThenBy(x=>x.Name)){
      string desc=e.IsGroup?GroupType(e.Type)+"  ·  "+Util.Clean(e.Now):e.Type+(e.Delay>0?"   ·   最近 "+e.Delay+" ms":"   ·   固定节点");
      add(e.Key(),Util.Clean(e.Name),desc,e.IsGroup?"layers":"server");
     }
    }
    if(tab==3&&text==""&&back==null){
     Action reopen=()=>ChooseRoute(key,picked,inherit,domain,back,site);
     list.Children.Add(MarginOf(Choice("识别本机出口","选择代理或虚拟网卡，加入当前方案并使用",()=>PickVpn("选择本机出口",false,v=>UseVpnInPlan(v,picked),reopen),false,"search"),0,0,5,6));
    }
    if(tab==3||tab==0&&text!="")foreach(var v in plan.Locals)add(v.Key(),v.Name,LocalDescription(v),"laptop");
    more();
    if(list.Children.Count==0)list.Children.Add(MarginOf(Para(tab==3&&text==""?"请先在「节点与链路」中添加本地 SOCKS5、HTTP 或 VPN 网卡。":"找不到匹配的可用线路。"),10,16));
    scroll.ScrollToTop();
   };
   TextBox search;Put(view,SearchBox(pinOnly?"搜索固定节点":"搜索当前分类，常用可搜全部线路","",s=>{text=s.Trim();render();},out search));
   Border tabs=null;Action updateTabs=null;
   updateTabs=()=>{
    if(tabs!=null)view.Children.Remove(tabs);
    if(pinOnly){Put(view,Txt("仅使用所选节点，不随 Clash 策略组切换。",13,skin.Accent,true),0,1);return;}
    tabs=AlignLeft(Segments(new[]{"常用","策略组","固定节点","本地 VPN"},tab,i=>{tab=i;search.Text="";updateTabs();render();},111,36));
    Put(view,tabs,0,1);
   };updateTabs();render();
   Dialog("选择出站线路",view,null,null,588,back,false);
  }
  internal void ConfirmApply(){
   if(session==null||busy){if(!busy)Renew();return;}
   if(!Dirty()){Notify("当前方案已与本订阅同步。可在「连接检查」确认实际使用的线路。");return;}
   var layer=Compiler.Build(plan,engine,false);
   var copy=Util.Clone(plan);
   var pane=Stack(false);
   pane.Children.Add(Choice(session.Profile.Title,ScopeText()+"  ·  "+copy.Programs.Count+" 个应用  ·  "+copy.Domains.Count+" 条域名",()=>{CloseDialog();page=4;Draw();},false,"code"));
   pane.Children.Add(MarginOf(Para("将备份当前方案，并向此订阅的独立扩展脚本写入 "+layer.Rules.Count+" 条规则。保留原有分流规则，热加载后新建连接生效。",14,skin.Ink),0,12));
   foreach(var a in copy.Programs.Take(8)){
    string via=a.Mode=="direct"?"直接连接":a.Mode=="rules"?copy.SitesSummary(a):copy.Friendly(a.Target);
    pane.Children.Add(MarginOf(Para(a.Name+"   ·   "+ModeName(a.Mode)+"   ·   "+via+(a.Helpers.Count==0?"":"   ·   "+a.Helpers.Count+" 个助手")+(a.TerminalPort==0?"":"   ·   终端 "+a.TerminalPort),12.5,skin.Ink),0,6));
   }
   if(copy.Programs.Count>8)pane.Children.Add(MarginOf(Para("另有 "+(copy.Programs.Count-8)+" 个应用，完整列表见应用分流。",12),0,6));
   var names=layer.Rules.Select(r=>r.Substring(r.LastIndexOf(',')+1)).Where(Engine.Usable).Distinct().ToArray();
   foreach(string name in names.Take(5)){
    string path=engine.Chain(name);
    pane.Children.Add(MarginOf(Para(path,12.5,skin.Accent),0,6));
   }
   if(names.Any(n=>new[]{"DIRECT","REJECT","REJECT-DROP"}.Contains(engine.Leaf(n))))pane.Children.Add(MarginOf(Para("所选策略组当前指向直连或拒绝。请确认这符合预期，再继续。",13,skin.Warm),0,8));
   if(copy.Empty())pane.Children.Add(MarginOf(Para("将撤除配置器增量并还原原始脚本。",13,skin.Warm),0,10));
   if(copy.Scope!="keep"||copy.Domains.Count>0)pane.Children.Add(MarginOf(Para("此方案包含全局或域名规则，会改变未选应用的匹配结果。",13,skin.Warm),0,10));
   if(layer.Listeners.Count>0)pane.Children.Add(MarginOf(Para("将由 Clash 在 127.0.0.1 启用 "+layer.Listeners.Count+" 个专属 HTTP 端口。本机其他进程也可使用，关闭应用的专属终端选项并应用即可移除。",13,skin.Warm),0,10));
   if(!engine.Tun)pane.Children.Add(MarginOf(Para("TUN 未开启。只有使用 Clash 代理的连接才能受控，命令行可从「终端代理」进入。",13,skin.Warm),0,10));
   pane.Children.Add(MarginOf(Para("不清空现有连接。正在传输的请求仍可能保留旧线路，必要时在应用中重新连接。",12),0,10));
   var target=session;
   Action save=()=>{
    Util.Require(!testMode,"界面预览禁止更改运行配置。");
    CloseDialog();applying=busy=true;layout.IsEnabled=false;Footer();
    BackgroundJob(()=>{target.Save(copy);return true;},ok=>{
     applying=false;layout.IsEnabled=true;LoadAll(false,true);
    },err=>{busy=applying=false;layout.IsEnabled=true;Footer();Notify(Util.Message(err));});
   };
   bool needsReview=testMode||copy.Scope!="keep"||copy.Domains.Count>0||!engine.Tun||session.Existing==null||copy.Empty()||names.Any(n=>new[]{"DIRECT","REJECT","REJECT-DROP"}.Contains(engine.Leaf(n)));
   if(needsReview||layer.Listeners.Count>0||copy.Programs.Any(a=>a.Mode=="rules"))Dialog("应用到当前订阅",pane,null,Btn("备份并应用",save,"check",true),534);
   else save();
  }
 }
}

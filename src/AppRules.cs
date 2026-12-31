using System;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Automation;

namespace PureIP {
 internal partial class MainWindow {
  // Each editor works on a copy. Cancelling the nested route or site picker
  // never adds an application or changes the mode in the main draft.
  internal void SiteRules(ProgramRule app,Action<ProgramRule> save,Action previous=null){
   var draft=Util.Clone(app);draft.Mode="rules";
   Action show=null;
   Action<AppSite> edit=old=>{
    var s=old==null?new AppSite{Target=app.Target}:Util.Clone(old);
    Action form=null;
    form=()=>{
     var panel=Stack(false);
     panel.Children.Add(Para("只匹配 "+draft.Name+" 及其已关联的进程和专属终端。",13,skin.Ink));
     TextBox domain;
     panel.Children.Add(Label("域名"));panel.Children.Add(Input(s.Host,out domain));
     AutomationProperties.SetName(domain,"专属域名");
     domain.TextChanged+=(o,e)=>s.Host=domain.Text;
     panel.Children.Add(MarginOf(CheckLine("包含子域名",s.Suffix,()=>{s.Suffix=!s.Suffix;form();}),0,9));
     panel.Children.Add(Label("命中后使用"));
     panel.Children.Add(Choice(plan.Friendly(s.Target),Resolved(s.Target),()=>ChooseRoute(s.Target,k=>{s.Target=k;form();},true,true,form,true),false,"route"));
     panel.Children.Add(MarginOf(Para("可选择固定节点、策略组、本地 VPN、直连或拦截。",12),0,10));
     Dialog(old==null?"添加专属域名":"编辑专属域名",panel,
      old==null?null:Btn("删除",()=>{draft.Sites.Remove(old);show();}),
      Btn("保存域名",()=>{
       s.Host=Util.Domain(s.Host);
       Util.Require(!draft.Sites.Any(x=>x!=old&&x.Match()==s.Match()),"这条域名规则已存在，请直接编辑。");
       if(old==null)draft.Sites.Add(s);else draft.Sites[draft.Sites.IndexOf(old)]=s;
       show();
      },"check",true),492,show);
    };form();
   };
   show=()=>{
    var pane=Stack(false);
    var top=Cols(-1,0);Put(top,Txt(draft.Sites.Count+" / 64 条域名规则",13.5,skin.Ink,true));
    var add=Btn("添加域名",()=>edit(null),"plus",false,33);add.IsEnabled=draft.Sites.Count<64;
    Put(top,add,1);pane.Children.Add(top);
    if(draft.Sites.Count==0)pane.Children.Add(MarginOf(Para("例如，给 example.com 选择一个节点。其他应用访问相同网站时，继续使用各自的分流方式。"),0,13));
    foreach(var item in draft.Sites.OrderByDescending(x=>x.Host.Length).ThenBy(x=>x.Suffix)){
     var site=item;
     pane.Children.Add(MarginOf(Choice(site.Host+(site.Suffix?"  ·  含子域名":"  ·  精确"),plan.Friendly(site.Target),()=>edit(site),false,"globe"),0,8,4));
    }
    var fallback=Choice("未匹配的请求",plan.Friendly(draft.Fallback),()=>ChooseRoute(draft.Fallback,k=>{draft.Fallback=k;show();},true,true,show,true),false,"direct");
    pane.Children.Add(MarginOf(fallback,0,14,4));
    pane.Children.Add(MarginOf(Para("先匹配全局域名例外，再按本应用最具体的域名匹配。此模式需要 Clash 能识别请求域名。",12),0,10));
    var done=Btn("使用规则",()=>{Util.Require(draft.Sites.Count>0,"请先添加要单独分流的域名。");save(draft);},"check",true);
    done.IsEnabled=draft.Sites.Count>0;
    Dialog(draft.Name+"  ·  专属规则",pane,null,done,526,previous);
   };show();
  }
  void ChooseSites(ProgramRule a){
   SiteRules(a,draft=>{
    Compiler.ValidateApps(plan.Programs.Where(x=>x!=a).Concat(new[]{draft}),false);
    if(plan.Programs.Contains(a))plan.Programs[plan.Programs.IndexOf(a)]=draft;
    else plan.Programs.Insert(0,draft);
    AppChanged(draft);
   });
  }
  void AppTerminal(StackPanel pane,ProgramRule draft,Action show){
   pane.Children.Add(Label("命令行"));
   pane.Children.Add(CheckLine("启用专属终端",draft.TerminalPort!=0,()=>{
    draft.TerminalPort=draft.TerminalPort==0?Terminal.Allocate(plan,engine):0;show();
   }));
   if(draft.TerminalPort!=0){
    var row=Cols(-1,0);Put(row,Txt("HTTP   127.0.0.1:"+draft.TerminalPort,13,skin.Accent,true));
    Put(row,Btn("重新分配",()=>{draft.TerminalPort=Terminal.Allocate(plan,engine,draft.TerminalPort);show();},"refresh",false,30),1);
    pane.Children.Add(MarginOf(row,0,5));
   }
   pane.Children.Add(MarginOf(Para(draft.TerminalPort==0?"需要让命令行工具沿用本应用的分流方式时再开启。":"应用后从「终端代理」打开。仅监听本机，本机其他进程也可使用此端口。",12),0,5));
  }
 }
}

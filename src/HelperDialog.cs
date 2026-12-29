using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Windows.Controls;

namespace PureIP {
 internal partial class MainWindow {
  void InspectHelpers(ProgramRule app,Action previous){
   // Changes live only on a draft until both dialogs have been accepted.
   var draft=Util.Clone(app);
   var otherApps=plan.Programs.Where(p=>p.Id!=draft.Id).ToList();
   var owners=new ProgramIndex(otherApps.Concat(new[]{draft}));
   Dictionary<string,int> found=null;
   Action refresh=null,show=null;
   Action<string> link=file=>{
    if(String.IsNullOrEmpty(file))return;
    Util.Require(!draft.OwnsFile(file),"这条路径已经在应用范围内。");
    Util.Require(Catalog.HelperAllowed(file),"系统组件、浏览器和共享解释器不适合作为专属助手。");
    var owner=owners.Owner(file);
    Util.Require(owner==null,"这条路径已有应用或安装目录规则。请先检查现有分流范围。");
    var next=Util.Clone(draft);
    next.Helpers.Add(file);
    Compiler.ValidateApps(otherApps.Concat(new[]{next}),false);
    draft.Helpers=next.Helpers;
    show();
   };
   show=()=>{
    owners=new ProgramIndex(otherApps.Concat(new[]{draft}));
    var panel=Stack(false);
    panel.Children.Add(Para("应用专属的助手可随主程序切换模式和出口。规则按 EXE 完整路径生效，其他程序启动同一路径时也会匹配。",13,skin.Ink));
    panel.Children.Add(Label("已关联的辅助程序  ·  "+draft.Helpers.Count));
    foreach(string file in draft.Helpers.ToArray()){
     string path=file;
     var row=Cols(-1,40);
     var title=Stack(false,Txt(Path.GetFileName(path),13.5,skin.Ink,true),Txt(path,12,skin.Sub));title.ToolTip=path;
     Put(row,title);Put(row,IconButton("close","移除 "+Path.GetFileName(path),()=>{draft.Helpers.Remove(path);show();},30),1);
     panel.Children.Add(MarginOf(row,0,0,0,8));
    }
    panel.Children.Add(AlignLeft(Btn("选择助手 EXE",()=>link(FilePicker()),"plus")));
    var heading=Cols(-1,36);
    Put(heading,Txt("当前子进程  ·  "+(found==null?"检查中":found.Values.Sum()+" 个"),13,skin.Sub,true));
    Put(heading,IconButton("refresh","刷新子进程",()=>refresh(),31),1);
    panel.Children.Add(MarginOf(heading,0,15,0,4));
    if(found!=null&&found.Count==0)panel.Children.Add(Para(draft.Path==""?"请先定位主程序，再检查子进程。":"未找到可确认的子进程。请启动应用后刷新，已配置的路径仍会生效。",12));
    if(found!=null)foreach(var item in found.OrderByDescending(x=>x.Value).ThenBy(x=>x.Key)){
     string file=item.Key;
     var owner=owners.Owner(file);
     bool shared=!Catalog.HelperAllowed(file);
     string info=owner==draft?"已覆盖":owner!=null?"随 "+owner.Name:shared?"共享进程 · 跳过":"未关联";
     var row=Cols(-1,0);
     var title=Stack(false,Txt(Path.GetFileName(file)+"   ×"+item.Value,13.3,skin.Ink,true),Txt(file,11.7,skin.Sub));title.ToolTip=file;
     Put(row,MarginOf(title,0,0,12));
     if(owner==null&&!shared)Put(row,Btn("关联",()=>link(file),"plus",false,30),1);
     else Put(row,Txt(info,12,owner==draft?skin.Good:skin.Sub,true),1);
     panel.Children.Add(MarginOf(row,0,4,0,9));
    }
    panel.Children.Add(MarginOf(Para("仅在此处打开或刷新时读取进程树。已退出、无权读取或脱离父进程的助手可能未列出。",12),0,9));
    Dialog(draft.Name+"  ·  子进程",panel,null,Btn("确定",()=>{app.Helpers=draft.Helpers;previous();},"check",true),548,previous);
   };
   refresh=()=>{
    found=null;show();var current=dialog;
    BackgroundJob(()=>ProcessTree.Inspect(draft),items=>{if(current==dialog){found=items;show();}},
     err=>{if(current==dialog){found=new Dictionary<string,int>();show();Notify(Util.Message(err));}});
   };
   refresh();
  }
 }
}

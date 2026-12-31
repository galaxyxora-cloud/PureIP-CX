using System;
using System.Collections.Generic;
using System.Linq;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Threading;

namespace PureIP {
 internal partial class MainWindow {
  internal Dictionary<string,Reading> readings=new Dictionary<string,Reading>();
  bool testing;
  DispatcherTimer expiry;
  string MeasureKey(string key){
   var leaf=ExitName(key);
   if(leaf.StartsWith("local:")){
    var v=plan.Locals.FirstOrDefault(x=>x.Key()==leaf);if(v!=null)leaf+=v.Kind+"|"+v.Address()+"|"+v.Binding;
   }
   return (session==null?"":session.ConfigHash)+"|"+leaf;
  }
  void Remember(string key,Reading r){
   readings[key]=r;
   if(expiry!=null)return;
   expiry=new DispatcherTimer{Interval=TimeSpan.FromMinutes(1)};
   expiry.Tick+=(sender,args)=>{
    var stale=readings.Where(x=>!x.Value.Fresh()).Select(x=>x.Key).ToArray();
    foreach(var k in stale)readings.Remove(k);
    if(readings.Count==0){expiry.Stop();expiry=null;}
    if(stale.Length!=0&&dialog==null&&page==0&&!busy&&!(System.Windows.Input.Keyboard.FocusedElement is TextBox))Draw();
   };
   expiry.Start();
  }
  string Measurement(string key){
   Reading r;if(!readings.TryGetValue(MeasureKey(key),out r)||!r.Fresh())return null;
   var q=r.Quality;
   if(q!=null){
    if(q.Incomplete||q.Historical||!q.Score.HasValue)return "部分数据 · "+r.Country;
    return "纯净度 "+q.Score+" · "+r.Country;
   }
   return (r.Ip.Contains(":")?"IPv6":r.Ip)+" · "+r.Country;
  }
  internal void CheckExit(string key){
   Util.Require(!testing&&!busy,"检测或加载正在进行中，请稍候。");
   string expected=ExitName(key);
   Util.Require(session!=null||testMode,"请先连接 Clash 并刷新当前订阅。");
   if(expected==""||!Engine.Usable(expected)){ChooseCheck(key);return;}
   Reading known;
   if(readings.TryGetValue(MeasureKey(key),out known)&&known.Fresh()){ShowReading(key,known);return;}
   ChooseCheck(key);
  }
  internal void ChooseCheck(string key){
   var pane=Stack(false);
   string target=ExitName(key);
   bool valid=Engine.Usable(target)&&(target.StartsWith("local:")||engine.Exits.ContainsKey(target)&&engine.Exits[target].Selectable()&&!engine.Exits[target].IsGroup);
   pane.Children.Add(Choice("待测线路",valid?Resolved(key):"点击选择可检测的单一出口，不改变应用配置",()=>ChooseRoute(key,ChooseCheck,true,false,()=>ChooseCheck(key)),false,"route"));
   pane.Children.Add(Label("纯净度检测"));
   pane.Children.Add(Para("先通过所选线路向 Cloudflare 核对出口与加密 DNS，验证失败时停止检测。",12.5,skin.Warm));
   if(!target.StartsWith("local:"))pane.Children.Add(MarginOf(Para("若节点服务器使用域名，先通过现有代理交给 Cloudflare 加密解析。",12.5),0,7));
   pane.Children.Add(Para("通过这条线路访问 ipnet.coffee，查询出口 IP、纯净度评分、网络类型和黑名单命中情况。免费接口限个人、测试与非商业用途。",13.5,skin.Ink));
   pane.Children.Add(MarginOf(Para("只想核对 IP 和地区时，选择「仅查 IP」。服务方会看到出口 IP，不会收到订阅内容或应用路径。",12.5),0,10));
   pane.Children.Add(MarginOf(Para("不切换 Clash 节点。结果在内存展示约 10 分钟。",12.5,skin.Accent),0,9));
   var ip=Btn("仅查 IP",()=>StartCheck(key,false),"pin");var check=Btn("测纯净度",()=>StartCheck(key,true),"shield",true);
   ip.IsEnabled=check.IsEnabled=valid;
   Dialog("出口 IP 与纯净度",pane,ip,check,530);
  }
  void StartCheck(string key,bool quality){
   var current=session;var expected=ExitName(key);
   Util.Require(!testMode&&current!=null&&!testing&&!busy,"请先连接 Clash，等待其他操作完成后重试。");
   Util.Require(expected!=""&&(Engine.Usable(expected)||expected.StartsWith("local:")),"当前线路不支持单独检测，请选择有效的单一出口。");
   var copy=Util.Clone(plan);string cacheKey=MeasureKey(key);
   testing=true;var note=Para("正在通过 "+NodeText(key)+" 访问 "+(quality?"ipnet.coffee":"Cloudflare")+"，完成后自动释放临时内核。",14);
   var hide=Btn("后台检测",CloseDialog);hide.Tag="only";
   Dialog(quality?"检测 IP 纯净度":"核实出口 IP",note,null,hide,465);var progress=dialog;
   BackgroundJob(()=>ExitTest.Verify(current,copy,key,expected,quality),r=>{
    testing=false;
    if(current!=session||cacheKey!=MeasureKey(key)||busy){
     if(dialog==progress){CloseDialog();Notify("当前配置或线路已变化，检测样本已丢弃。");}
     return;
    }
    Remember(cacheKey,r);
    if(dialog==progress||dialog==null){
     Draw();ShowReading(key,r);
    }
   },e=>{
    testing=false;
    if(dialog!=progress&&dialog!=null||busy)return;
    var retry=Btn("重新选择",()=>ChooseCheck(key),null,true);retry.Tag="only";
    Dialog("未取得检测结果",Para(e is InvalidOperationException?e.Message:"无法通过指定线路完成检测，请检查连通性后重试。没有切换到其他线路。",14,skin.Ink),Btn("关闭",CloseDialog),retry,480);
   });
  }
  Grid ResultLine(string caption,string value){
   var row=Cols(103,-1);Put(row,Txt(caption,13,skin.Sub));
   Put(row,Para(value,13,skin.Ink),1);return MarginOf(row,0,7);
  }
  internal void ShowReading(string key,Reading r,LocalRoute local=null){
   var pane=Stack(false);var q=r.Quality;
   var top=Cols(-1,0);
   var address=Stack(false,Txt((local==null?NodeText(key):local.Name)+"   /   "+r.Country+"   ·   "+r.At.ToString("HH:mm:ss"),12.5,skin.Sub),MarginOf(Para(r.Ip,r.Ip.Length>22?15:19,skin.Ink),0,4));
   Put(top,MarginOf(address,0,0,10));
   var copy=IconButton("copy","复制出口 IP",()=>{Clipboard.SetText(r.Ip);Notify("出口 IP 已复制。");},33,skin.Nav);
   Put(top,copy,1);
   pane.Children.Add(top);
   if(q!=null){
    bool partial=q.Incomplete||q.Historical;
    Brush color=partial||!q.Score.HasValue?skin.Warm:q.Score>=75?skin.Good:q.Score>=40?skin.Warm:skin.Red;
    var score=Cols(116,-1);
    Put(score,Stack(true,Txt(q.Score.HasValue?q.Score.ToString():"—",32,color,true),MarginOf(Txt(" / 100",13,skin.Sub),4,10)));
    var detail=Stack(false,Txt("IP 纯净度   ·   "+(partial?"数据有限":q.Grade()),14,skin.Ink,true));
    var bar=Cols(Math.Max(0.1,q.Score??0)*-1,-Math.Max(0.1,100-(q.Score??0)));
    if(q.Score>0)Put(bar,Box(null,color,4));
    var bg=Box(bar,skin.Edge,4);bg.Height=6;detail.Children.Add(MarginOf(bg,0,9));Put(score,detail,1);
    pane.Children.Add(MarginOf(Box(score,skin.Header,14,null,15),0,13,0,6));
    pane.Children.Add(ResultLine("网络类型",q.Type));
    pane.Children.Add(ResultLine("运营商",q.Network));
    pane.Children.Add(ResultLine("识别标记",q.Flags.Count>0?String.Join("  ·  ",q.Flags):partial?"信息不足":"未标记"));
    pane.Children.Add(ResultLine("DNS 黑名单",q.Blacklist));
    if(q.Reasons.Count>0)pane.Children.Add(ResultLine("评分依据",String.Join("\n",q.Reasons)));
    if(partial)pane.Children.Add(MarginOf(Para((q.Historical?"含历史数据。":"")+(q.Incomplete?"部分检测未完成。":"")+"缺少标记不能说明没有风险。",12.5,skin.Warm),0,9));
    pane.Children.Add(MarginOf(Para("来源为 ipnet.coffee，分数越高表示其识别的风险越少。结果仅代表本次出口样本，不能保证网站可用或账号资格。",12),0,13));
   }else pane.Children.Add(MarginOf(Para("本次仅通过 Cloudflare 核实了出口 IP 和地区。出口可能随连接变化。"),0,12));
   Dialog(q==null?"出口 IP":"IP 纯净度",pane,Btn("重新检测",()=>{if(local==null)ChooseCheck(key);else LocalCheck(local,true);},"refresh"),Btn("完成",CloseDialog,null,true),516);
  }
 }
}

using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Map=System.Collections.Generic.Dictionary<string,object>;
namespace PureIP {
 // Operate only on Clash Verge's generated block-list format. Unknown formats
 // fail closed, without round-tripping other YAML through a lossy serializer.
 internal sealed class Overlay {
  readonly List<string> lines;
  readonly string newline;
  const string Conflict="运行配置和订阅记录不一致，请在 Clash Verge 重新应用当前订阅，再刷新。";
  public Overlay(string yaml){
   newline=yaml.Contains("\r\n")?"\r\n":"\n";
   lines=yaml.Replace("\r\n","\n").Split('\n').ToList();
  }
  int Index(string top){
   var indexes=Enumerable.Range(0,lines.Count).Where(i=>Regex.IsMatch(lines[i],"^"+top+@":\s*$")).ToList();
   Util.Require(indexes.Count==1,"当前订阅的 "+top+" 区段不是支持的块格式，未做更改。");return indexes[0];
  }
  int End(int start){int i=start+1;while(i<lines.Count&&(String.IsNullOrWhiteSpace(lines[i])||lines[i].StartsWith(" ")||lines[i].StartsWith("- ")||lines[i].StartsWith("#")))i++;return i;}
  string Indent(int k){return k+1<lines.Count&&lines[k+1].StartsWith("  - ")?"  ":"";}
  static string Value(string s){
   s=s.Trim();if(s.StartsWith("\""))return Util.Read<string>(s);
   if(s.StartsWith("'")&&s.EndsWith("'"))return s.Substring(1,s.Length-2).Replace("''","'");
   return s;
  }
  public List<string> AllRules(){
   int start=Index("rules");string mark=Indent(start)+"- ";
   var rs=new List<string>();
   foreach(var r in lines.Skip(start+1).Take(End(start)-start-1)){
    if(String.IsNullOrWhiteSpace(r)||r.TrimStart().StartsWith("#"))continue;
    Util.Require(r.StartsWith(mark),"发现多行或非标准格式的路由规则，已保留原配置。");
    rs.Add(Value(r.Substring(mark.Length)));
   }
   return rs;
  }
  void Rules(Layer before,Layer after){
   int start=Index("rules");string mark=Indent(start)+"- ";
   foreach(var r in before.Rules){
    Util.Require(start+1<lines.Count&&lines[start+1].StartsWith(mark),Conflict);
    string actual=Value(lines[start+1].Substring(mark.Length));
    Util.Require(actual==r||actual==r.Substring(0,r.LastIndexOf(',')+1)+"REJECT",Conflict);
    lines.RemoveAt(start+1);
   }
   lines.InsertRange(start+1,after.Rules.Select(r=>mark+Layer.Quote(r)));
  }
  static void CheckProxy(List<string> rows,Map expected){
   string first=rows[0].Trim().Substring(2);
   Map found=new Map();
   if(first.StartsWith("{"))found=Util.Read<Map>(first);
   else foreach(var row in new[]{first}.Concat(rows.Skip(1))){
    int cut=row.IndexOf(':');Util.Require(cut>0,Conflict);
    found.Add(row.Substring(0,cut).Trim(),Value(row.Substring(cut+1)));
   }
   Util.Require(found.Count==expected.Count&&expected.Keys.All(k=>Util.Same(found.S(k),expected.S(k))),Conflict);
  }
  void Proxies(Layer before,Layer after){
   if(before.Proxies.Count+after.Proxies.Count==0)return;
   int start=Index("proxies");string mark=Indent(start)+"- ";
   foreach(var proxy in before.Proxies){
    Util.Require(start+1<lines.Count&&lines[start+1].StartsWith(mark),Conflict);
    int end=start+2;while(end<lines.Count&&lines[end].StartsWith(Indent(start)+"  ")&&!lines[end].StartsWith(mark))end++;
    CheckProxy(lines.GetRange(start+1,end-start-1),proxy);
    lines.RemoveRange(start+1,end-start-1);
   }
   foreach(var proxy in after.Proxies)Util.Require(!lines.Skip(start+1).Take(End(start)-start-1).Any(s=>s.Contains(proxy.S("name"))),"本地代理和订阅名称发生冲突。");
   lines.InsertRange(start+1,after.Proxies.Select(m=>mark+Util.J(m)));
  }
  void Listeners(Layer before,Layer after){
   if(before.Listeners.Count+after.Listeners.Count==0)return;
   var keys=Enumerable.Range(0,lines.Count).Where(i=>lines[i].StartsWith("listeners:",StringComparison.Ordinal)).ToList();
   Util.Require(keys.Count<=1,"存在重复的 listeners 区段，已取消写入。");
   int start=keys.Count==0?Index("rules"):keys[0];
   const string empty=@"\Alisteners: *\[ *\] *\z";
   const string block=@"\Alisteners: *\z";
   after.EmptyListeners=null;
   if(keys.Count==0){
    Util.Require(before.Listeners.Count==0,Conflict);
    lines.Insert(start,"listeners:");
   }else if(Regex.IsMatch(lines[start],empty)){
    Util.Require(before.Listeners.Count==0,Conflict);
    after.EmptyListeners=lines[start];lines[start]="listeners:";
   }else{
    Util.Require(Regex.IsMatch(lines[start],block),"仅支持块状 listeners 或空数组，已保留原配置。");
    if(before.Listeners.Count>0)after.EmptyListeners=before.EmptyListeners;
   }
   // Keep the existing indentation, even when the first item follows comments.
   var first=lines.Skip(start+1).Take(End(start)-start-1).FirstOrDefault(x=>x.Trim()!=""&&!x.TrimStart().StartsWith("#"));
   Util.Require(first==null||first.StartsWith("- ")||first.StartsWith("  - "),"仅支持块状 listeners 列表，已保留原配置。");
   if(keys.Count!=0&&before.Listeners.Count==0&&first==null&&after.EmptyListeners==null)after.EmptyListeners=lines[start];
   string indent=first!=null&&first.StartsWith("  - ")?"  ":"",mark=indent+"- ";
   foreach(var expected in before.Listeners){
    Util.Require(start+1<lines.Count&&lines[start+1].StartsWith(mark),Conflict);
    int end=start+2;
    while(end<lines.Count&&lines[end].StartsWith(indent+"  ")&&!lines[end].StartsWith(mark)&&lines[end].Trim()!=""&&!lines[end].TrimStart().StartsWith("#"))end++;
    CheckProxy(lines.GetRange(start+1,end-start-1),expected);
    lines.RemoveRange(start+1,end-start-1);
   }
   var rest=lines.Skip(start+1).Take(End(start)-start-1).Where(x=>x.Trim()!=""&&!x.TrimStart().StartsWith("#")).ToList();
   if(after.Listeners.Count==0&&rest.Count==0){
    if(before.EmptyListeners!=null&&(Regex.IsMatch(before.EmptyListeners,empty)||Regex.IsMatch(before.EmptyListeners,block)))lines[start]=before.EmptyListeners;
    else lines.RemoveAt(start);
    return;
   }
   foreach(var item in after.Listeners){
    string port=@"(?<![0-9])"+item.N("port")+@"(?![0-9])";
    Util.Require(!rest.Any(line=>line.Contains(item.S("name"))||Regex.IsMatch(line,port)),"专属终端与订阅中的监听名称或端口冲突。请重新分配。");
   }
   lines.InsertRange(start+1,after.Listeners.Select(m=>mark+Util.J(m)));
  }
  void Dns(Layer before,Layer after){
   if(before.Dns.Count+after.Dns.Count==0)return;
   int start=Index("dns");int end=End(start);
   int pos=-1;bool active=false;
   for(int i=start+1;i<end;i++){
    if(lines[i].Trim()=="enable: true")active=true;
    if(lines[i].StartsWith("  nameserver-policy:")){
     Util.Require(pos<0&&lines[i].Trim()=="nameserver-policy:","该订阅使用非标准 DNS 策略，已保留原配置。");pos=i;
    }
   }
   Util.Require(active||after.Dns.Count==0,"Clash DNS 尚未开启，无法设置分域解析。");
   if(pos<0){Util.Require(before.Dns.Count==0,Conflict);pos=start+1;lines.Insert(pos,"  nameserver-policy:");}
   var remove=new List<int>();
   for(int i=pos+1;i<lines.Count&&lines[i].StartsWith("    ");i++){
    if(lines[i].StartsWith("      ")||lines[i].TrimStart().StartsWith("- "))continue;
    int cut=lines[i].IndexOf(": ",StringComparison.Ordinal);
    if(cut<0)cut=lines[i].LastIndexOf(':');if(cut<0)continue;
    string key=Value(lines[i].Substring(0,cut));
    if(before.Dns.ContainsKey(key)){
     Util.Require(Value(lines[i].Substring(cut+1))==before.Dns[key],Conflict);remove.Add(i);
    }else Util.Require(!after.Dns.ContainsKey(key),"该域名已有订阅 DNS 规则，请避免覆盖原策略。");
   }
   Util.Require(remove.Count==before.Dns.Count,Conflict);
   remove.Reverse();foreach(int i in remove)lines.RemoveAt(i);
   lines.InsertRange(pos+1,after.Dns.Select(pair=>"    "+Util.J(pair.Key)+": "+Util.J(pair.Value)));
   if(pos+1>=lines.Count||!lines[pos+1].StartsWith("    "))lines.RemoveAt(pos);
  }
  public string Apply(Layer before,Layer after){
   Rules(before,after);Proxies(before,after);Dns(before,after);Listeners(before,after);
   return String.Join(newline,lines);
  }
 }
 internal class Session {
  public Profile Profile;
  public Engine Engine;
  public Package Existing;
  public string ScriptHash,ConfigHash;
  public static Session Open(bool flows=true){
   var s=new Session();s.Profile=Profile.Active();
   var script=Profile.Text(s.Profile.Script);string clean;
   s.Existing=ScriptFile.Unwrap(script,out clean);s.ScriptHash=Util.Hash(script);
   var yaml=Profile.Text(s.Profile.Config);s.ConfigHash=Util.Hash(yaml);
   s.Engine=new Control(yaml).Inspect(flows);s.Profile.Check();
   return s;
  }
  public static void CheckLive(Engine e,string yaml){
   Util.Require(e.Mode=="rule","请先将 Clash Verge 切换为规则模式，再应用配置。");
   Util.Require(!Util.Same(e.ProcessMode,"off"),"当前内核已禁用进程识别。请在 Clash 中启用进程匹配。");
   var rules=new Overlay(yaml).AllRules();
   Util.Require(rules.Count==e.Rules.Count,"运行内核与配置文件的规则数量不同，请在 Clash 重新应用订阅。");
   for(int i=0;i<rules.Count;i++){
    var item=e.Rules[i];var raw=rules[i];var target=item.S("proxy");
    Util.Require(target!=""&&(raw.EndsWith(","+target,StringComparison.Ordinal)||raw.Contains(","+target+",")),"运行规则与配置文件不一致，已停止更改（第 "+(i+1)+" 条）。");
   }
  }
  public static void Verify(Engine before,Engine after,Layer oldLayer,Layer next){
   Util.Require(after.Port==before.Port&&after.HttpPort==before.HttpPort&&after.Tun==before.Tun&&after.Mode==before.Mode&&after.Device==before.Device,"Clash 模式或监听端口意外变化。");
   string[] rules1=before.Rules.Skip(oldLayer.Rules.Count).Select(x=>x.S("type")+"\n"+x.S("payload")+"\n"+x.S("proxy")).ToArray();
   string[] rules2=after.Rules.Skip(next.Rules.Count).Select(x=>x.S("type")+"\n"+x.S("payload")+"\n"+x.S("proxy")).ToArray();
   Util.Require(rules1.SequenceEqual(rules2),"订阅原有规则校验失败。");
   for(int i=0;i<next.Rules.Count;i++){
    string r=next.Rules[i];var actual=after.Rules[i];
    Util.Require(r.EndsWith(","+actual.S("proxy"),StringComparison.Ordinal)&&(!r.StartsWith("PROCESS-PATH-REGEX,")||r.Contains(","+actual.S("payload")+",")),"新规则未按预期加载。");
    if(r.StartsWith("IN-NAME,"))Util.Require(actual.S("type")=="InName"&&r=="IN-NAME,"+actual.S("payload")+","+actual.S("proxy"),"专属终端规则校验失败。");
   }
   Terminal.VerifyPorts(after,oldLayer,next);
   foreach(var m in next.Proxies)Util.Require(after.Exits.ContainsKey(m.S("name")),"本地 VPN 未能载入。");
   foreach(var ex in before.Exits.Values.Where(n=>n.Type=="Selector"&&n.Name!="GLOBAL"&&n.Now!="")){
    Exit a;Util.Require(after.Exits.TryGetValue(ex.Name,out a)&&a.Now==ex.Now,"订阅的手动策略发生变化，请检查 Clash 的记忆选择设置。");
   }
  }
  public string[] History(){
   var dir=Path.Combine(Profile.Home(),"history");
   if(!Directory.Exists(dir))return new string[0];
   return Directory.GetFiles(dir,"*.json").OrderByDescending(s=>s).ToArray();
  }
  public void Save(Plan plan){
   Profile.Check();
   if(plan.Version!=Plan.CurrentVersion)plan=Util.Clone(plan).Upgrade();
   var script=Profile.Text(Profile.Script);var yaml=Profile.Text(Profile.Config);
   Util.Require(Util.Hash(script)==ScriptHash&&Util.Hash(yaml)==ConfigHash,"Clash 配置已更新，请刷新并重新核对线路。");
   var api=new Control(yaml);var before=api.Inspect(false);
   CheckLive(before,yaml);
   var layer=Compiler.Build(plan,before,true);
   var old=Existing==null?new Layer():Existing.Layer;
   string original;ScriptFile.Unwrap(script,out original);
   Terminal.CheckPorts(before,old,layer);
   var nextYaml=new Overlay(yaml).Apply(old,layer);
   var nextScript=ScriptFile.Wrap(original,new Package{Plan=plan,Layer=layer});
   string dir=Path.Combine(Profile.Home(),"history");
   Directory.CreateDirectory(dir);
   var path=Path.Combine(dir,DateTime.Now.ToString("yyyyMMdd-HHmmss-fff")+".json");
   if(!File.Exists(Path.Combine(Profile.Home(),"initial.js")))Util.Atomic(Path.Combine(Profile.Home(),"initial.js"),original);
   string pending=path+"."+Guid.NewGuid().ToString("N")+".pending";
   Util.Atomic(pending,Util.J(Existing==null?new Plan():Existing.Plan));
   bool change=nextYaml!=yaml;
   bool installed=false,wroteScript=false,wroteConfig=false;
   try{
    Profile.Check();
    Util.Require(Profile.Text(Profile.Script)==script&&Profile.Text(Profile.Config)==yaml,"配置在加载期间变化，请刷新后重试。");
    if(change){
     installed=true;api.Reload(nextYaml);
     var after=api.Inspect(false);
     Verify(before,after,old,layer);
    }
    Profile.Check();
    Util.Require(Profile.Text(Profile.Script)==script&&Profile.Text(Profile.Config)==yaml,"订阅刚刚更新，请刷新后重试。");
    if(script!=nextScript){Util.Atomic(Profile.Script,nextScript);wroteScript=true;}
    if(change){Util.Atomic(Profile.Config,nextYaml);wroteConfig=true;}
    Util.Require(Profile.Text(Profile.Script)==nextScript&&Profile.Text(Profile.Config)==nextYaml,"文件写入校验未通过。");
    File.Move(pending,path);
   }catch(Exception ex){
    bool recovered=true;
    try{
     if(wroteConfig&&Profile.Text(Profile.Config)==nextYaml)Util.Atomic(Profile.Config,yaml);
     if(wroteScript&&Profile.Text(Profile.Script)==nextScript)Util.Atomic(Profile.Script,script);
     if(installed){
      Profile.Check();
      Util.Require(Profile.Text(Profile.Config)==yaml,"订阅已变化。");
      api.Reload(yaml);
      var rolledBack=api.Inspect(false);
      Verify(before,rolledBack,old,old);
      Terminal.VerifyPorts(rolledBack,layer,old);
     }
    }catch{recovered=false;}
    if(recovered)try{File.Delete(pending);}catch{}
    throw new InvalidOperationException(Util.Message(ex)+(recovered?" 已保留原配置。":" 无法确认回退状态，请在 Clash Verge 中检查当前订阅并重新加载。"));
   }
   foreach(string extra in History().Skip(30))try{if(Regex.IsMatch(Path.GetFileName(extra),@"^\d{8}-\d{6}-\d{3}\.json$"))File.Delete(extra);}catch{}
  }
 }
}

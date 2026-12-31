using System;
using System.Reflection;
using System.Collections.Generic;
using System.Collections;
using System.Globalization;
using System.IO;
using System.Linq;
using System.Security.Cryptography;
using System.Text;
using System.Text.RegularExpressions;
using System.Web.Script.Serialization;
using Map=System.Collections.Generic.Dictionary<string,object>;

[assembly: AssemblyCompany("Chengxu · CX")]
[assembly: AssemblyTitle("纯净ip配置器")]
[assembly: AssemblyDescription("Windows 独立应用分流 · 本机 VPN 与终端代理")]
[assembly: AssemblyProduct("纯净ip配置器")]


namespace PureIP {
 internal static class Util {
  public static string Root=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"CX-Data");
  public static string Sys(string relative){return Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.Windows),relative);}
  public static readonly Encoding U8=new UTF8Encoding(false,true);
  public static JavaScriptSerializer Json(){return new JavaScriptSerializer{MaxJsonLength=33554432,RecursionLimit=120};}
  public static string J(object x){return Json().Serialize(x);}
  public static T Read<T>(string x){return Json().Deserialize<T>(x);}
  public static T Clone<T>(T x){return Read<T>(J(x));}
  public static string Hash(string x){using(var h=SHA256.Create())return BitConverter.ToString(h.ComputeHash(U8.GetBytes(x))).Replace("-","");}
  public static string Id(){return Guid.NewGuid().ToString("N").Substring(0,12);}
  public static void Require(bool ok,string msg){if(!ok)throw new InvalidOperationException(msg);}
  public static string Message(Exception e){
   if(e is InvalidOperationException)return e.Message;
   if(e is UnauthorizedAccessException)return "没有权限读取或更新配置，请以运行 Clash Verge 的用户打开。";
   if(e is TimeoutException)return "本地内核响应超时。请确认 Clash Verge 已运行，再刷新检查。";
   if(e is IOException)return "读取本地文件或连接 Clash 失败。请关闭正在编辑配置的程序，刷新后重试。";
   return "操作未完成，请刷新配置后重试（"+e.GetType().Name+"）。";
  }
  public static string S(this Map m,string k){object v;return m!=null&&m.TryGetValue(k,out v)&&v!=null?v.ToString():"";}
  public static int N(this Map m,string k){int i;return Int32.TryParse(m.S(k),out i)?i:0;}
  public static bool B(this Map m,string k){return m.S(k).Equals("true",StringComparison.OrdinalIgnoreCase);}
  public static Map M(this Map m,string k){object v;return m!=null&&m.TryGetValue(k,out v)?v as Map:null;}
  public static IEnumerable<object> A(this Map m,string k){object v;var a=m!=null&&m.TryGetValue(k,out v)?v as IEnumerable:null;return a==null?Enumerable.Empty<object>():a.Cast<object>();}
  public static string Clean(string s){return Regex.Replace(s??"",@"(?:\ud83c[\udde6-\uddff]){2}|[\u2600-\u27bf\ufe0e\ufe0f]|\ud83c[\udc00-\udfff]|[\ud83d\ud83e][\udc00-\udfff]","").Trim();}
  public static bool Same(string a,string b){return String.Equals(a,b,StringComparison.OrdinalIgnoreCase);}
  public static bool Under(string path,string root){return !String.IsNullOrWhiteSpace(root)&&path.StartsWith(root.TrimEnd('\\')+"\\",StringComparison.OrdinalIgnoreCase);}
  public static void Atomic(string path,string text){
   Directory.CreateDirectory(Path.GetDirectoryName(path));
   string tmp=path+"."+Guid.NewGuid().ToString("N")+".tmp";
   try{
    using(var stream=new FileStream(tmp,FileMode.CreateNew,FileAccess.Write,FileShare.None)){
     var data=U8.GetBytes(text);stream.Write(data,0,data.Length);stream.Flush(true);
    }
    if(File.Exists(path)){
     Require((File.GetAttributes(path)&FileAttributes.ReparsePoint)==0,"遇到链接文件，已停止写入。");
     File.Replace(tmp,path,null);
    }else File.Move(tmp,path);
   }finally{if(File.Exists(tmp))File.Delete(tmp);}
  }
  public static string Domain(string name){
   string s=(name??"").Trim().TrimEnd('.').ToLowerInvariant();
   try{s=new IdnMapping{UseStd3AsciiRules=true}.GetAscii(s);}catch(ArgumentException){throw new InvalidOperationException("请输入域名，例如 example.com，不含协议、端口或路径。");}
   System.Net.IPAddress addr;
   Require(!System.Net.IPAddress.TryParse(s,out addr)&&s.Length<=253&&s.Contains(".")&&s.Split('.').All(t=>Regex.IsMatch(t,@"^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$"))&&!s.EndsWith(".local"),"请输入有效的公网域名，例如 example.com。");
   return s;
  }
 }
 public class AppSite {
  public string Host="",Target="default";
  public bool Suffix=true;
  public string Match(){return (Suffix?"DOMAIN-SUFFIX,":"DOMAIN,")+Host;}
 }
 public class ProgramRule {
  public string Id=Util.Id(),Name="",Path="",Preset="",Target="default",Mode="full";
  public bool Children, SystemApp;
  public List<string> Helpers=new List<string>();
  public List<AppSite> Sites=new List<AppSite>();
  public string Fallback="direct";
  public int TerminalPort;
  public string Inbound(){return "PureIP-CLI-"+Id;}
  public Map Listener(){
   return new Map{{"name",Inbound()},{"type","http"},{"listen","127.0.0.1"},{"port",TerminalPort}};
  }
  public bool Uses(string key){
   return Mode=="rules"?Fallback==key||Sites.Any(s=>s.Target==key):Mode!="direct"&&Target==key;
  }
  public bool OwnsFile(string path){
   return !String.IsNullOrEmpty(path)&&(Util.Same(Path,path)||Helpers.Any(x=>Util.Same(x,path)));
  }
  internal static string Literal(string path){
   Util.Require(Regex.IsMatch(path??"",@"^[a-zA-Z]:\\")&&path.EndsWith(".exe",StringComparison.OrdinalIgnoreCase)&&path.IndexOfAny(new char[]{'\n','\r',',','\0','"','*','?'})<0,"应用路径无效或包含不支持的逗号。");
   Util.Require(Util.Same(System.IO.Path.GetFullPath(path),path),"请使用应用的完整路径。");
   return EscapePath(path);
  }
  static string EscapePath(string path){
   // Parentheses are counted by Mihomo's logical rule parser even in a regex.
   return Regex.Escape(path).Replace(@"\(",@"\x28").Replace(@"\)",@"\x29").Replace(")",@"\x29").Replace(@"\ "," ").Replace(@"\#","#");
  }
  internal string HelperMatch(){
   return "(?i)^(?<PureIP_"+Id+"_extra>"+String.Join("|",Helpers.Select(Literal))+")$";
  }
  public string Match(){
   if(Preset=="chrome"&&String.IsNullOrEmpty(Path))
    return @"(?i)^(?<PureIP_chrome>[a-z]:\\.*\\Google\\Chrome\\Application\\"+(Children?@".*\.exe":@"chrome\.exe")+")$";
   string re=Literal(Path);
   if(Children){
    Util.Require(Catalog.SafeFolder(Path),"请选择应用专属安装目录，不能将共用目录整体分流。");
    re=EscapePath(System.IO.Path.GetDirectoryName(Path)+"\\")+@".*\.exe";
   }
   return "(?i)^(?<PureIP_"+Id+">"+re+")$";
  }
  public bool Contains(string exe){
   if(String.IsNullOrEmpty(exe)||!exe.EndsWith(".exe",StringComparison.OrdinalIgnoreCase))return false;
   if(OwnsFile(exe))return true;
   if(Path=="")return Preset=="chrome"&&Regex.IsMatch(exe,Match(),RegexOptions.CultureInvariant,TimeSpan.FromMilliseconds(100));
   return Children&&Util.Under(exe,System.IO.Path.GetDirectoryName(Path));
  }
 }
 // Use the same priority as the generated rules, including nested installations.
 internal sealed class ProgramIndex {
  readonly Dictionary<string,ProgramRule> exact=new Dictionary<string,ProgramRule>(StringComparer.OrdinalIgnoreCase);
  readonly List<ProgramRule> folders=new List<ProgramRule>();
  public ProgramIndex(IEnumerable<ProgramRule> apps){
   foreach(var a in apps){
    if(a.Children||a.Path=="")folders.Add(a);
    else exact[a.Path]=a;
    foreach(string name in a.Helpers)exact[name]=a;
   }
   folders=folders.OrderByDescending(FolderLength).ToList();
  }
  public static int FolderLength(ProgramRule a){return String.IsNullOrEmpty(a.Path)?0:(Path.GetDirectoryName(a.Path)??"").Length;}
  public ProgramRule Owner(string exe){
   if(String.IsNullOrEmpty(exe))return null;
   ProgramRule app;
   return exact.TryGetValue(exe,out app)?app:folders.FirstOrDefault(a=>a.Contains(exe));
  }
 }
 public class LocalRoute {
  public string Id=Util.Id(),Name="",Kind="socks5",Adapter="",Binding="";
  public bool IPv6;
  public int Port=10808;
  public string Key(){return "local:"+Id;}
  public string Alias(){return "PureIP-VPN-"+Id;}
  public string Address(){return Kind=="direct"?Adapter:(IPv6?"[::1]:":"127.0.0.1:")+Port;}
  public Map Definition(){
   var m=new Map{{"name",Alias()},{"type",Kind}};
   if(Kind=="direct"){m["interface-name"]=Adapter;m["udp"]=true;}
   else{m["server"]=IPv6?"::1":"127.0.0.1";m["port"]=Port;if(Kind=="socks5")m["udp"]=false;}
   return m;
  }
 }
 public class DomainRule {
  public string Host="",Target="default",Dns="";
  public bool Suffix=true,DnsViaRoute=false;
  public string DnsKey(){return (Suffix?"+.":"")+Host;}
 }
 public class Plan {
  public const int CurrentVersion=5;
  public int Version=CurrentVersion;
  public string Scope="keep",Default="follow";
  public List<ProgramRule> Programs=new List<ProgramRule>();
  public List<DomainRule> Domains=new List<DomainRule>();
  public List<LocalRoute> Locals=new List<LocalRoute>();
  public bool Empty(){return Programs.Count==0&&Domains.Count==0&&Locals.Count==0&&Scope=="keep"&&Default=="follow";}
  public string Friendly(string key){
   if(key=="default")return Default=="follow"?"跟随 Clash":Default=="default"?"未选择":"默认 · "+Friendly(Default);
   if(key=="follow")return "跟随 Clash";
   if(key=="direct")return "直接连接";
   if(key=="reject")return "拦截";
   if(key=="dns")return "仅设置 DNS";
   if(key.StartsWith("local:")){var loc=Locals.Find(a=>a.Key()==key);return loc==null?"本地出口已移除":loc.Name;}
   if(key.StartsWith("fixed:"))return "固定 · "+Util.Clean(key.Substring(6));
   return key.StartsWith("node:")?Util.Clean(key.Substring(5)):"未指定";
  }
  public string SitesSummary(ProgramRule app){return app.Sites.Count+" 条专属规则  ·  其余"+(app.Fallback=="direct"?"直连":"走 "+Friendly(app.Fallback));}
  public static Plan Initial(){return new Plan{Programs=Catalog.Presets()};}
  public bool Uses(string key){return Default==key||Programs.Any(p=>p.Uses(key))||Domains.Any(d=>d.Target==key);}
  public Plan Upgrade(){
   Util.Require(Version>=1&&Version<=CurrentVersion,"请使用创建此方案的版本或更高版本。");
   Version=CurrentVersion;return this;
  }
 }
 public class Exit {
  public string Name,Type,Now;
  public int Delay;
  public bool IsGroup;
  public bool? Udp;
  public string Key(){return (IsGroup?"node:":"fixed:")+Name;}
  public bool Selectable(){
   return Engine.Usable(Name)&&(IsGroup||!new[]{"direct","reject","pass","dns","compatible","rejectdrop"}.Contains((Type??"").ToLowerInvariant()));
  }
  public List<string> Members=new List<string>();
 }
 public class Flow {
  public string Path,Host,Rule,Inbound;
  public string[] Chain;
 }
 public class Engine {
  public string Version="",Mode="",Main="",Device="",ProcessMode="";
  public int Port,HttpPort,ServerPid;
  public bool Tun;
  public List<int> Ports=new List<int>();
  public List<Map> Rules=new List<Map>();
  public List<Flow> Flows=new List<Flow>();
  public Dictionary<string,Exit> Exits=new Dictionary<string,Exit>();
  public static string RouteName(string key){
   return key.StartsWith("fixed:")?key.Substring(6):key.StartsWith("node:")?key.Substring(5):"";
  }
  public bool Available(string key){
   Exit n;
   return Exits.TryGetValue(RouteName(key),out n)&&n.Selectable()&&(!key.StartsWith("fixed:")||!n.IsGroup);
  }
  public string Resolve(string key){
   if(key=="follow")return Leaf(Main);
   if(key.StartsWith("fixed:"))return Available(key)?RouteName(key):"";
   if(key.StartsWith("node:"))return Leaf(RouteName(key));
   return key;
  }
  public string Leaf(string name){
   var seen=new HashSet<string>();Exit n;
   while(!String.IsNullOrEmpty(name)&&seen.Add(name)){
    if(!Exits.TryGetValue(name,out n)||!n.IsGroup)return name;
    if(n.Type=="LoadBalance")return "";
    name=n.Now;
   }
   return "";
  }
  public string Chain(string name){
   var seen=new HashSet<string>();var result=new List<string>();Exit n;
   while(!String.IsNullOrEmpty(name)&&seen.Add(name)){
    result.Add(Util.Clean(name));
    if(!Exits.TryGetValue(name,out n)||!n.IsGroup)break;
    name=n.Now;
   }
   return String.Join("  →  ",result);
  }
  public static bool Usable(string s){return !String.IsNullOrWhiteSpace(s)&&s.Trim()==s&&!new[]{"DIRECT","REJECT","GLOBAL","REJECT-DROP","PASS","PASS-RULE","COMPATIBLE","REJECT-TINYGIF"}.Contains(s)&&!s.StartsWith("PureIP-VPN-")&&!Regex.IsMatch(s,@"[,\r\n]|剩余流量|到期时间|距离下次|订阅到期|官网地址");}
 }
}

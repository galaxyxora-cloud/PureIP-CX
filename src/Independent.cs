using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using System.Threading;

namespace PureIP {
 // Each entry carries its own verified endpoints. Editing a favorite or
 // refreshing a subscription cannot silently redirect a previously saved app.
 internal sealed class IndependentSite {
  public string Host="";
  public bool Suffix=true;
  public LocalRoute Route=null;
  internal bool Matches(string host){
   return Util.Same(host,Host)||Suffix&&host.EndsWith("."+Host,StringComparison.OrdinalIgnoreCase);
  }
 }
 internal sealed class IndependentApp {
  public string Id=Util.Id(),Name="",Path="";
  public bool Folder=false;
  public LocalRoute Route=null;
  public List<IndependentSite> Sites=new List<IndependentSite>();
  public Dictionary<string,string> Pins=new Dictionary<string,string>();
  internal string Expected(LocalRoute v){
   string ip;
   return Pins.TryGetValue(Util.Hash(VerifiedPath.Key(v)),out ip)?ip:"";
  }
  internal void PrunePins(){
   var providers=Providers().Select(v=>Util.Hash(VerifiedPath.Key(v))).ToArray();
   foreach(var key in Pins.Keys.Except(providers).ToList())Pins.Remove(key);
  }
  internal static string Caption(LocalRoute v){
   if(v==null)return "选择本机出口";
   return v.Kind=="reject"?"拦截":v.Name;
  }
  internal static bool IsProvider(LocalRoute v){return v!=null&&v.Kind!="reject";}
  internal IEnumerable<IndependentSite> Ordered(){
   return Sites.OrderByDescending(x=>x.Host.Length).ThenBy(x=>x.Suffix);
  }
  internal LocalRoute Resolve(string host){
   var rule=Ordered().FirstOrDefault(x=>x.Matches(host.TrimEnd('.')));
   return rule==null?Route:rule.Route;
  }
  internal IEnumerable<LocalRoute> Providers(){
   return new[]{Route}.Concat(Sites.Select(x=>x.Route)).Where(IsProvider)
    .GroupBy(x=>x.Kind+"|"+x.Address()+"|"+x.Binding).Select(g=>g.First());
  }
  internal bool Covers(string exe){
   return Util.Same(Path,exe)||Folder&&Util.Under(exe,System.IO.Path.GetDirectoryName(Path));
  }
  static void ValidateRoute(LocalRoute v,bool site){
   Util.Require(v!=null&&(site||IsProvider(v)),"请先选择本机代理或 VPN 网卡。");
   if(!IsProvider(v))return;
   VpnBook.Validate(v);
   if(v.Kind=="direct")Util.Require(!Regex.IsMatch(v.Adapter,@"[\p{Cc}\p{Cf}]"),"网卡名称无效。");
  }
  internal void Validate(){
   Util.Require(Regex.IsMatch(Id??"",@"\A[a-z0-9]{12,32}\z"),"无效的独立应用标识。");
   Util.Require(!String.IsNullOrWhiteSpace(Name)&&Name.Length<=64&&Name.Trim()==Name&&!Regex.IsMatch(Name,@"[\p{Cc}\p{Cf}]"),"应用名称须为 1 到 64 个可见字符。");
   Util.Require(!String.IsNullOrWhiteSpace(Path)&&Regex.IsMatch(Path,@"\A[a-zA-Z]:\\[^:""*?<>|\p{Cc}]+\.exe\z",RegexOptions.IgnoreCase)&&
    Util.Same(System.IO.Path.GetFullPath(Path),Path)&&!Catalog.Blocked(Path)&&VpnDiscovery.Client(Path)=="","请选择本机应用的完整 EXE 路径，不能选择代理内核或系统服务。");
   if(Folder)Util.Require(Catalog.SafeFolder(Path),"此目录由多个应用共用，不能整体接管。");
   ValidateRoute(Route,false);
   Util.Require(Sites!=null&&Sites.Count<=64,"每个应用最多支持 64 条专属域名。");
   var seen=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   foreach(var site in Sites){
    Util.Require(site!=null&&Util.Domain(site.Host)==site.Host&&seen.Add((site.Suffix?"*.":"")+site.Host),"域名无效或重复。");
    ValidateRoute(site.Route,true);
   }
   Util.Require(!Providers().Any(v=>v.Kind!="direct"&&v.Binding==VpnDiscovery.Identity("exe",Path)),"不能把代理进程分流到自身。");
   Util.Require(Pins!=null&&Pins.All(x=>Providers().Any(v=>Util.Hash(VerifiedPath.Key(v))==x.Key)&&Reading.From(x.Value,"").Ip==x.Value),"出口 IP 锁定记录无效，请重新检查线路。");
  }
  internal void CheckLive(bool launch){
   Validate();
   if(launch)Util.Require(Util.Same(Catalog.LaunchPath(Path),Path),"应用位置已变更，请重新指定 EXE。");
   foreach(var v in Providers()){
    try{Catalog.Test(v,new Engine(),true);}
    catch(Exception error){throw new InvalidOperationException("「"+Caption(v)+"」不可用。"+IndependentBook.Error(error));}
   }
  }
 }
 internal sealed class IndependentBook {
  public int Version=1;
  public List<IndependentApp> Apps=new List<IndependentApp>();
  internal static string FileName{get{return Path.Combine(Util.Root,"local-apps.json");}}
  internal static string Error(Exception e){
   if(e is UnauthorizedAccessException)return "无权读取应用或本机数据目录，请检查权限。";
   if(e is FileNotFoundException||e is DirectoryNotFoundException)return "找不到应用或文件，请重新选择应用路径。";
   if(e is IOException)return "无法读取应用或保存独立分流设置，请检查文件和目录权限。";
   if(e is TimeoutException)return "本机出口响应超时，请检查 VPN 连接。";
   return e is InvalidOperationException?e.Message:"操作未完成，请检查应用路径和 VPN 连接。";
  }
  internal static IndependentBook Open(){
   var file=new FileInfo(FileName);
   if(!file.Exists)return new IndependentBook();
   Util.Require(file.Length<=8388608&&(file.Attributes&FileAttributes.ReparsePoint)==0,"无法确认独立分流文件，已保留原文件。");
   IndependentBook book=null;
   try{book=Util.Read<IndependentBook>(File.ReadAllText(file.FullName,Util.U8));}catch{}
   Util.Require(book!=null,"独立分流文件无法读取，已保留原文件。");
   book.Validate();return book;
  }
  internal void Validate(){
   Util.Require(Version==1&&Apps!=null&&Apps.Count<=128,"独立分流文件版本不受支持或超过 128 个应用。");
   var keys=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   foreach(var app in Apps){
    Util.Require(app!=null,"独立分流条目损坏。");app.Validate();
    Util.Require(keys.Add(app.Id)&&keys.Add(app.Name)&&keys.Add(app.Path),"该应用、名称或 ID 已存在，请编辑原规则。");
   }
  }
  internal IndependentApp Find(string name){
   var app=Apps.FirstOrDefault(x=>Util.Same(x.Id,name)||Util.Same(x.Name,name)||Util.Same(x.Path,name));
   Util.Require(app!=null,"未找到独立分流应用。请用 --list-apps 查看名称或 ID。");
   return app;
  }
  internal void Save(IndependentApp app){Change(app.Id,app);}
  internal void Remove(string id){Change(id,null);}
  void Change(string id,IndependentApp next){
   using(var mutex=new Mutex(false,@"Local\PureIP.Independent."+Util.Hash(FileName.ToUpperInvariant()))){
    bool locked=false;
    try{
     try{locked=mutex.WaitOne(1800);}catch(AbandonedMutexException){locked=true;}
     Util.Require(locked,"其他窗口正在更新分流，请稍后重试。");
     var current=Open();
     Util.Require(Util.J(this)==Util.J(current),"独立分流已在其他窗口修改，请先刷新。");
     int removed=current.Apps.RemoveAll(x=>x.Id==id);
     if(next!=null)current.Apps.Insert(0,Util.Clone(next));
     else Util.Require(removed==1,"要移除的应用不存在，请刷新。");
     current.Validate();
     var data=Util.J(current);
     Util.Require(Util.U8.GetByteCount(data)<=8388608,"独立分流记录过大，请减少域名或应用数量。");
     Util.Atomic(FileName,data);Apps=current.Apps;
    }finally{if(locked)mutex.ReleaseMutex();}
   }
  }
 }
}

using System;
using System.Linq;
using System.Collections.Generic;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using Map=System.Collections.Generic.Dictionary<string,object>;
namespace PureIP {
 public class Layer {
  public List<string> Rules=new List<string>();
  public List<Map> Proxies=new List<Map>();
  public List<Map> Listeners=new List<Map>();
  public string EmptyListeners;
  public List<string> Fixed=new List<string>();
  public Dictionary<string,string> Dns=new Dictionary<string,string>();
  public Layer ForApp(ProgramRule a){
   var subset=new Layer();
   var main="PROCESS-PATH-REGEX,"+a.Match();
   var helper=a.Helpers.Count>0?"PROCESS-PATH-REGEX,"+a.HelperMatch():null;
   var cli="IN-NAME,"+a.Inbound();
   subset.Rules=Rules.Where(r=>r.Contains(main)||helper!=null&&r.Contains(helper)||
    a.TerminalPort!=0&&(r.StartsWith(cli+",",StringComparison.Ordinal)||r.Contains("("+cli+")"))).ToList();
   subset.Listeners=Listeners.Where(m=>m.S("name")==a.Inbound()).ToList();
   subset.Proxies=Proxies.Where(m=>subset.Rules.Any(r=>r.EndsWith(","+m.S("name"),StringComparison.Ordinal))).ToList();
   return subset;
  }
  public string Preview(){
   var s=new StringBuilder("# 纯净ip配置器 · 仅显示本软件生成的增量\n");
   if(Listeners.Count>0){s.AppendLine("listeners:");foreach(var m in Listeners)s.AppendLine("  - "+Util.J(m));}
   if(Proxies.Count>0){s.AppendLine("proxies:");foreach(var p in Proxies)s.AppendLine("  - "+Util.J(p));}
   if(Dns.Count>0){
    s.AppendLine("dns:\n  nameserver-policy:");foreach(var p in Dns)s.AppendLine("    "+Util.J(p.Key)+": "+Util.J(p.Value));
   }
   if(Rules.Count>0){s.AppendLine("rules:");foreach(var r in Rules)s.AppendLine("  - "+Quote(r));}
   if(Rules.Count+Proxies.Count+Dns.Count==0)s.AppendLine("# 无增量，保留订阅原有配置");
   return s.ToString();
  }
  public static string Quote(string s){return "'"+s.Replace("'","''")+"'";}
 }
 internal static class Compiler {
  const string Lan="OR,((DOMAIN,localhost),(DOMAIN-SUFFIX,local),(IP-CIDR,127.0.0.0/8,no-resolve),(IP-CIDR,10.0.0.0/8,no-resolve),(IP-CIDR,172.16.0.0/12,no-resolve),(IP-CIDR,192.168.0.0/16,no-resolve),(IP-CIDR,169.254.0.0/16,no-resolve),(IP-CIDR,100.64.0.0/10,no-resolve),(IP-CIDR6,::1/128,no-resolve),(IP-CIDR6,fe80::/10,no-resolve),(IP-CIDR6,fc00::/7,no-resolve))";
  const string Cn="OR,((GEOSITE,cn),(GEOIP,CN))";
  static string And(string a,string b){return "AND,(("+a+"),("+b+"))";}
  static string Target(string key,Plan p,Engine e){
   if(key=="default")key=p.Default;
   if(key=="direct")return "DIRECT";
   if(key=="reject")return "REJECT";
   if(key.StartsWith("local:")){
    var l=p.Locals.Find(x=>x.Key()==key);
    Util.Require(l!=null,"找不到所选的本地 VPN，请重新选择线路。");return l.Alias();
   }
   var name=key=="follow"?e.Main:Engine.RouteName(key);
   if(key.StartsWith("fixed:"))Util.Require(e.Available(key),"固定节点「"+Util.Clean(name)+"」已失效或已变为策略组。请选择有效的单个节点。");
   Util.Require(Engine.Usable(name)&&e.Exits.ContainsKey(name)&&e.Exits[name].Selectable(),key=="follow"?"没有识别出 Clash 主策略组，请手动选择默认线路。":"当前订阅中找不到可用线路「"+Util.Clean(name)+"」，请重新选择。");
   return name;
  }
  public static string DnsValue(string value){
   var s=(value??"").Trim();IPAddress ip;
   if(s=="")return "";
   if(IPAddress.TryParse(s,out ip)&&!IPAddress.IsLoopback(ip)&&!ip.Equals(IPAddress.Any)&&!ip.Equals(IPAddress.IPv6Any))return ip.ToString();
   Uri u;
   Util.Require(Uri.TryCreate(s,UriKind.Absolute,out u)&&u.Scheme=="https"&&!u.IsLoopback&&u.UserInfo==""&&u.Fragment==""&&u.Query==""&&u.Host.Contains(".")&&!Regex.IsMatch(s,@"[\s\\,]"),"DNS 请使用解析器 IP 或不含账号和参数的 HTTPS 地址。");
   return u.AbsoluteUri;
  }
  internal static string RoutedDns(DomainRule rule,Plan plan,Engine engine){
   string value=DnsValue(rule.Dns);
   if(!rule.DnsViaRoute)return value;
   IPAddress ip;
   Util.Require(value.StartsWith("https://",StringComparison.OrdinalIgnoreCase)&&IPAddress.TryParse(new Uri(value).DnsSafeHost,out ip),
    "跟随线路时请使用 IP 地址形式的 HTTPS DNS，例如 https://1.1.1.1/dns-query，避免先解析服务域名。");
   Util.Require(rule.Target!="dns"&&rule.Target!="reject"&&rule.Target!="direct","请选择具体的代理出口或关闭解析跟随。");
   string name=Target(rule.Target,plan,engine);
   Util.Require(!Regex.IsMatch(name,@"[&#=%?\p{Cc}]|^(?i:rules|direct|reject|h3|disable-ipv6|skip-cert-verify|ecs|ecs-override)$")&&name.Trim()==name,"此线路名称不能安全地用于 DNS 参数，请更换线路。");
   return value+"#"+name;
  }
  static void Route(Layer layer,string rule,string target,HashSet<string> tcp){
   if(tcp.Contains(target))layer.Rules.Add((rule=="MATCH"?"NETWORK,UDP":And(rule,"NETWORK,UDP"))+",REJECT");
   layer.Rules.Add(rule+","+target);
  }
  public static void ValidateApps(IEnumerable<ProgramRule> apps,bool strict){
   var paths=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   var folders=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   var ids=new HashSet<string>();
   foreach(var a in apps){
    Util.Require(Regex.IsMatch(a.Id,@"^[a-zA-Z0-9_]{1,40}$")&&ids.Add(a.Id)&&new[]{"full","smart","direct","rules"}.Contains(a.Mode),"无效或重复的应用规则。");
    Util.Require(a.Helpers!=null&&a.Helpers.Count<=32,"每个应用最多关联 32 个辅助程序。");
    Util.Require(a.Sites!=null&&a.Sites.Count<=64,"每个应用最多设置 64 条专属域名规则。");
    if(a.Mode=="rules"){
     Util.Require(a.Sites.Count>0,"请至少添加一条应用专属域名规则。");
     Util.Require(!String.IsNullOrWhiteSpace(a.Fallback)&&a.Fallback!="dns","请为未匹配的请求指定线路。");
    }
    var sites=new HashSet<string>();
    foreach(var site in a.Sites){
     Util.Require(site!=null&&Util.Domain(site.Host)==site.Host&&sites.Add(site.Match()),"应用专属域名无效或重复。");
     Util.Require(!String.IsNullOrWhiteSpace(site.Target)&&site.Target!="dns","请为专属域名选择有效的出站线路。");
    }
    a.Match();
    Util.Require(!Catalog.Blocked(a.Path),"不能把代理内核、配置器或关键系统进程加入分流。");
    Util.Require(paths.Add(a.Path),"同一路径不能同时作为应用或其他应用的辅助程序。");
    if(a.Children&&a.Path!="")Util.Require(folders.Add(Path.GetDirectoryName(a.Path)),"有多个应用覆盖同一目录。请只保留一个目录规则。");
    if(strict&&a.Path!="")Util.Require(File.Exists(a.Path),a.Name+" 的路径已失效。请在应用详情中重新定位 EXE。");
    foreach(string file in a.Helpers){
     ProgramRule.Literal(file);
     Util.Require(Catalog.HelperAllowed(file),"共享运行时、浏览器和系统组件不能作为专属辅助程序。");
     Util.Require(paths.Add(file),"辅助程序与已配置的应用路径重复。请先移除另一条规则。");
     if(strict)Util.Require(File.Exists(file),a.Name+" 的辅助程序已失效，请在进程范围中移除或重新选择。");
    }
   }
  }
  public static Layer Build(Plan p,Engine e,bool strict){
   var l=new Layer();
   Util.Require(p.Version>=1&&p.Version<=Plan.CurrentVersion&&new[]{"keep","list","all"}.Contains(p.Scope),"不支持的方案版本或分流范围。");
   Util.Require(p.Programs.Count<=250&&p.Domains.Count<=300&&p.Locals.Count<=64,"规则数量超过轻量版的单次应用上限。");
   ValidateApps(p.Programs,strict);
   var ports=new HashSet<int>(e.Ports.Concat(p.Locals.Where(v=>v.Kind!="direct").Select(v=>v.Port))){e.Port,e.HttpPort};
   foreach(var a in p.Programs.Where(a=>a.TerminalPort!=0)){
    Util.Require(a.TerminalPort>=1024&&a.TerminalPort<=65535&&ports.Add(a.TerminalPort),"专属终端端口无效或与其他线路冲突，请重新分配。");
    l.Listeners.Add(a.Listener());
   }
   var tcp=new HashSet<string>();
   var used=new HashSet<string>();
   var bypass=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   foreach(var v in p.Locals){
    Util.Require(Regex.IsMatch(v.Id,"^[a-z0-9]{8,32}$")&&!String.IsNullOrWhiteSpace(v.Name)&&used.Add(v.Id),"本地线路名称或标识无效。");
    Util.Require(new[]{"http","socks5","direct"}.Contains(v.Kind),"不支持的本地线路。");
    if(v.Kind=="direct")Util.Require(!String.IsNullOrWhiteSpace(v.Adapter)&&!Util.Same(v.Adapter,e.Device)&&v.Adapter.IndexOfAny(new[]{'\r','\n'})==-1,"请选择其他 VPN 网卡，不能绑定 Clash 自身。");
    else{
     Util.Require(v.Port>0&&v.Port<=65535&&!e.Ports.Contains(v.Port),"本地端口无效或会引起 Clash 回环。");
     tcp.Add(v.Alias());
    }
    if(p.Uses(v.Key())){
     if(strict)Catalog.Test(v,e,false);
     if(v.Kind!="direct"){
      var owner=Catalog.ListenerOwner(v.Port,v.IPv6);
      if(owner!=""){
       Util.Require(Catalog.AllowedProvider(owner,e,Catalog.ListenerPid(v.Port,false,v.IPv6)),"不能使用当前内核或系统服务的端口。");
       Util.Require(!p.Programs.Any(a=>a.Mode!="direct"&&a.Contains(owner)),"本地代理 "+Path.GetFileName(owner)+" 也被选中了，请先移除该程序的代理规则以避免回环。");
      }
      bool broad=p.Scope=="all"||p.Domains.Any(d=>d.Target==v.Key()||d.Target=="default"&&p.Default==v.Key());
      if(broad){
       Util.Require(owner!=""&&owner.IndexOfAny(new[]{',','\n','\r'})<0,"全局或域名出口需要确认本地代理的进程路径。请先启用它，或使用仅改所选应用。");
       Util.Require(!Regex.IsMatch(Path.GetFileName(owner),@"(?i)^(?:pythonw?|node|javaw?|dotnet|pwsh|powershell|cmd)\.exe$"),"全局分流无法安全绕开共享运行时，请将此本地端口仅用于所选应用。");
       if(bypass.Add(owner))l.Rules.Add("PROCESS-PATH,"+owner+",DIRECT");
      }
     }
     l.Proxies.Add(v.Definition());
    }
   }
   if(p.Default!="follow")Target(p.Default,p,e);
   // Keep the browser from retrying QUIC on an unrelated rule when an
   // explicitly selected HTTP outbound only supports TCP.
   foreach(var n in e.Exits.Values)if(!n.IsGroup&&(n.Udp==false||Util.Same(n.Type,"http")))tcp.Add(n.Name);
   if(p.Scope!="keep")l.Rules.Add(Lan+",DIRECT");
   var domains=new HashSet<string>();
   foreach(var d in p.Domains.OrderByDescending(x=>x.Host.Length).ThenBy(x=>x.Suffix)){
    Util.Require(Util.Domain(d.Host)==d.Host&&domains.Add(d.DnsKey()),"域名重复或无效，请检查域名规则。");
    if(d.Target!="dns")Route(l,(d.Suffix?"DOMAIN-SUFFIX,":"DOMAIN,")+d.Host,Target(d.Target,p,e),tcp);
    if(!String.IsNullOrWhiteSpace(d.Dns))l.Dns.Add(d.DnsKey(),RoutedDns(d,p,e));
    else Util.Require(d.Target!="dns"&&!d.DnsViaRoute,"请先选择解析器。");
   }
   // Named terminal inbounds take precedence over the command's own EXE.
   // Both paths use the same exceptions, site order and fallback.
   Action<ProgramRule,string> emit=(a,exe)=>{
    if(a.Mode=="direct"){l.Rules.Add(exe+",DIRECT");return;}
    if(p.Scope=="keep")l.Rules.Add(And(exe,Lan)+",DIRECT");
    if(a.Mode=="rules"){
     foreach(var site in a.Sites.OrderByDescending(s=>s.Host.Length).ThenBy(s=>s.Suffix))
      Route(l,And(exe,site.Match()),Target(site.Target,p,e),tcp);
     Route(l,exe,Target(a.Fallback,p,e),tcp);
     return;
    }
    if(a.Mode=="smart")l.Rules.Add(And(exe,Cn)+",DIRECT");
    Route(l,exe,Target(a.Target,p,e),tcp);
   };
   foreach(var a in p.Programs.Where(x=>x.TerminalPort!=0))emit(a,"IN-NAME,"+a.Inbound());
   // Exact program and helper paths precede the most specific install folder.
   foreach(var a in p.Programs){
    if(!a.Children&&a.Path!="")emit(a,"PROCESS-PATH-REGEX,"+a.Match());
    if(a.Helpers.Count>0)emit(a,"PROCESS-PATH-REGEX,"+a.HelperMatch());
   }
   foreach(var a in p.Programs.Where(x=>x.Children||x.Path=="").OrderByDescending(ProgramIndex.FolderLength))emit(a,"PROCESS-PATH-REGEX,"+a.Match());
   if(p.Scope=="list")l.Rules.Add("MATCH,DIRECT");
   if(p.Scope=="all"){l.Rules.Add(Cn+",DIRECT");Route(l,"MATCH",Target(p.Default,p,e),tcp);}
   // Pin by concrete proxy name. A renamed group must never substitute for a pin.
   l.Fixed=l.Rules.Select(r=>r.Substring(r.LastIndexOf(',')+1)).Distinct()
    .Where(name=>e.Exits.ContainsKey(name)&&!e.Exits[name].IsGroup&&e.Exits[name].Selectable()).ToList();
   return l;
  }
 }
 public class Package {
  public Plan Plan;
  public Layer Layer;
 }
 internal static class ScriptFile {
  const string Start="// PureIP:1 ";
  const string Open="\nfunction main(config, profileName) {\n  var cfg = (function () {\n";
  const string Close="\n    return main(config, profileName);\n  })();\n";
  // Only append data from the serializer. The existing per-profile code runs in
  // an isolated lexical scope, and never runs inside this Windows application.
  const string Tail=@"
  var proxies = cfg.proxies || [];
  var groups = cfg['proxy-groups'] || [];
  var known = ['DIRECT', 'REJECT'];
  proxies.concat(groups).forEach(function (p) { known.push(p.name); });
  var pinned = Object.create(null);
  (layer.Fixed || []).forEach(function(name){pinned[name]=false;});
  proxies.forEach(function(p){
    if (Object.prototype.hasOwnProperty.call(pinned,p.name))
      pinned[p.name]=!(/^(direct|reject|reject-drop|pass|dns|compatible)$/i.test(p.type));
  });
  groups.forEach(function(g){if (Object.prototype.hasOwnProperty.call(pinned,g.name)) pinned[g.name]=false;});
  var added = layer.Proxies.filter(function(p){return known.indexOf(p.name) < 0;});
  added.forEach(function(p){known.push(p.name);});
  if(added.length) cfg.proxies = added.concat(proxies);
  var ports = layer.Listeners || [];
  if (ports.length) {
    var existing = cfg.listeners || [];
    ports.forEach(function (item) {
      if (existing.some(function (x) {return x.name === item.name || +x.port === item.port;}) ||
          ['port','mixed-port','socks-port','tproxy-port','redir-port'].some(function (k) {return +cfg[k] === item.port;}))
        throw new Error('PureIP CX: terminal port or listener name conflict');
    });
    cfg.listeners = ports.concat(existing);
  }
  var rules = layer.Rules.map(function(line) {
    var i = line.lastIndexOf(',');
    var dest = line.slice(i+1);
    return known.indexOf(dest) >= 0 && pinned[dest] !== false ? line : line.slice(0,i+1)+'REJECT';
  });
  cfg.rules = rules.concat(cfg.rules || []);
  if(Object.keys(layer.Dns).length) {
    var dns = cfg.dns || {};
    var policy = dns['nameserver-policy'] || {};
    Object.keys(layer.Dns).forEach(function (key) {
      var value = layer.Dns[key], at = value.indexOf('#');
      if(at >= 0){
        var target = value.slice(at+1);
        if(known.indexOf(target)<0 || pinned[target]===false) value=value.slice(0,at)+'#REJECT';
      }
      if(!Object.prototype.hasOwnProperty.call(policy,key)) policy[key] = value;
    });
    dns['nameserver-policy'] = policy;
    cfg.dns = dns;
  }
  return cfg;
}
";
  public static string Wrap(string original,Package pack){
   if(pack==null||pack.Plan.Empty())return original;
   Util.Require(Regex.IsMatch(original,@"\bfunction\s+main\s*\(")&&!original.Contains("// PureIP:"),"扩展脚本不是标准 main 函数或含有其他托管段，已取消覆盖。");
   string obj=Convert.ToBase64String(Util.U8.GetBytes(Util.J(pack)));
   string body=Open+original+Close+"  var layer = "+Util.J(pack.Layer).Replace("\u2028","\\u2028").Replace("\u2029","\\u2029")+";"+Tail;
   return Start+Util.Hash(obj+body)+" "+original.Length+" "+obj+body;
  }
  public static Package Unwrap(string file,out string original){
   original=file;
   if(!file.StartsWith(Start,StringComparison.Ordinal)){
    Util.Require(!file.Contains("// PureIP:"),"发现其他版本的托管脚本，已保留原文件。");return null;
   }
   int pos=file.IndexOf('\n');
   const string stop="托管脚本被其他程序编辑，已阻止覆盖。请先在 Clash Verge 检查订阅扩展脚本。";
   Util.Require(pos>0,stop);var header=file.Substring(Start.Length,pos-Start.Length).Split(' ');
   int len=0;string body=file.Substring(pos);
   Util.Require(header.Length==3&&Int32.TryParse(header[1],out len)&&len>=0&&body.StartsWith(Open,StringComparison.Ordinal)&&body.Length>=Open.Length+len&&Util.Hash(header[2]+body)==header[0],stop);
   original=body.Substring(Open.Length,len);
   var result=Util.Read<Package>(Util.U8.GetString(Convert.FromBase64String(header[2])));
   Util.Require(result!=null&&result.Layer!=null&&result.Plan!=null,"无法读取本版本的托管配置。");
   result.Plan.Upgrade();
   return result;
  }
 }
}

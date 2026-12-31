using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;
using Map=System.Collections.Generic.Dictionary<string,object>;

namespace PureIP {
 // This optional engine never receives provider credentials or a subscription.
 // Each HTTP outbound terminates at a process-checked VerifiedPath relay.
 internal static class CaptureRules {
  internal const string Device="PureIP-CX";
  internal static string Identity(LocalRoute v){return Util.Hash(VerifiedPath.Key(v));}
  internal static string Snapshot(IndependentBook book){return Util.Hash(Util.J(book));}
  internal static string Pattern(IndependentApp app){
   var path=app.Folder?Path.GetDirectoryName(app.Path).TrimEnd('\\')+"\\":app.Path;
   // Escape only regular expression metacharacters shared by .NET and RE2.
   var escaped=Regex.Replace(path,@"[\\.+*?()\[\]{}^$|]",m=>"\\"+m.Value);
   return "(?i)^"+escaped+(app.Folder?@".*\.exe":"")+"$";
  }
  internal static Dictionary<string,LocalRoute> Providers(IndependentBook book){
   return book.Apps.SelectMany(a=>a.Providers()).GroupBy(Identity).ToDictionary(g=>g.Key,g=>g.First());
  }
  internal static string Pin(IndependentBook book,LocalRoute route){
   var pins=book.Apps.Select(a=>a.Expected(route)).Where(p=>p!="").Distinct().ToArray();
   Util.Require(pins.Length<2,"同一出口锁定了不同的 IP，请先统一锁定记录。");
   return pins.FirstOrDefault()??"";
  }
  internal static void Validate(IndependentBook book){
   book.Validate();Util.Require(book.Apps.Count>0,"请先添加独立分流应用。");
   foreach(var item in book.Apps){
    Util.Require(!book.Apps.Any(other=>item!=other&&item.Covers(other.Path)),"多个应用的接管目录重叠，请关闭重复的目录匹配。");
   }
   foreach(var route in Providers(book).Values){
    Util.Require(route.Kind!="direct"||!Util.Same(route.Adapter,Device),"不能使用接管网卡作为上游。");
    Pin(book,route);
   }
  }
  static Map Destination(string pattern,string tag){
   var rule=new Map{{"process_path_regex",new[]{pattern}},{"action",tag==null?"reject":"route"}};
   if(tag!=null)rule["outbound"]=tag;
   return rule;
  }
  internal static Map Compose(IndependentBook book,string resolver,Dictionary<string,int> ports,bool ipv6){
   Validate(book);
   var providers=Providers(book);
   Util.Require(providers.ContainsKey(resolver)&&providers.Keys.All(k=>ports.ContainsKey(k)&&ports[k]>0&&ports[k]<=65535)&&
    ports.Count==ports.Values.Distinct().Count(),"接管出口或加密 DNS 线路无效。");
   var tags=new Dictionary<string,string>();
   var outbounds=new List<Map>();
   foreach(var key in providers.Keys){
    string tag="verified-"+(tags.Count+1);
    tags.Add(key,tag);
    outbounds.Add(new Map{{"type","http"},{"tag",tag},{"server","127.0.0.1"},{"server_port",ports[key]}});
   }
   outbounds.Add(new Map{{"type","direct"},{"tag","other"}});
   var rules=new List<Map>{
    new Map{{"port",53},{"action","hijack-dns"}},
    new Map{{"process_path_regex",book.Apps.Select(Pattern).ToArray()},{"network","udp"},{"action","reject"}},
    new Map{{"process_path_regex",book.Apps.Select(Pattern).ToArray()},{"network","tcp"},{"action","sniff"},{"sniffer",new[]{"tls","http"}},{"timeout","350ms"}}
   };
   foreach(var app in book.Apps){
    string pattern=Pattern(app);
    foreach(var site in app.Ordered()){
     var rule=Destination(pattern,IndependentApp.IsProvider(site.Route)?tags[Identity(site.Route)]:null);
     rule[site.Suffix?"domain_suffix":"domain"]=new[]{site.Host};
     rules.Add(rule);
    }
    rules.Add(Destination(pattern,tags[Identity(app.Route)]));
   }
   var dns=new Map{{"type","https"},{"tag","encrypted"},{"server",(ipv6?VerifiedPath.Dns6:VerifiedPath.Dns4).ToString()},
    {"path","/dns-query"},{"tls",new Map{{"enabled",true},{"server_name",VerifiedPath.Resolver}}},{"detour",tags[resolver]}};
   var tun=new Map{{"type","tun"},{"tag","capture"},{"interface_name",Device},
    {"address",new[]{"172.29.254.1/30","fd9a:3891:9aca::1/126"}},{"auto_route",true},{"strict_route",true},
    {"stack","mixed"},{"dns_mode","hijack"},{"mtu",1500}};
   return new Map{
    {"log",new Map{{"level","fatal"},{"timestamp",false}}},
    {"dns",new Map{{"servers",new[]{dns}},{"final","encrypted"},{"reverse_mapping",true}}},
    {"inbounds",new[]{tun}},{"outbounds",outbounds},
    {"route",new Map{{"auto_detect_interface",true},{"default_domain_resolver","encrypted"},{"rules",rules},{"final","other"}}}
   };
  }
 }
}

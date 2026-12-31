using System;
using System.Collections.Generic;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text.RegularExpressions;
using Map=System.Collections.Generic.Dictionary<string,object>;

namespace PureIP {
 internal sealed class Reading {
  public string Ip,Country;
  public DateTime At;
  public Quality Quality;
  public bool Fresh(){
   var age=DateTime.Now-At;
   return age>=TimeSpan.Zero&&age<TimeSpan.FromMinutes(10);
  }
  internal static Reading From(string raw,string country){
   const string invalid="检测服务没有返回有效的公网 IP。";
   IPAddress ip;
   Util.Require(IPAddress.TryParse(raw,out ip)&&Regex.IsMatch(raw,@"\A[0-9A-Fa-f:.]{2,45}\z"),invalid);
   if(ip.IsIPv4MappedToIPv6)ip=ip.MapToIPv4();
   var bytes=ip.GetAddressBytes();
   if(ip.AddressFamily==AddressFamily.InterNetwork){
    Util.Require(raw.Contains(":")||raw==ip.ToString(),invalid);
    Util.Require(bytes[0]!=0&&bytes[0]!=10&&bytes[0]!=127&&bytes[0]<224&&
     !(bytes[0]==100&&bytes[1]>=64&&bytes[1]<=127)&&!(bytes[0]==169&&bytes[1]==254)&&
     !(bytes[0]==172&&bytes[1]>=16&&bytes[1]<=31)&&!(bytes[0]==192&&bytes[1]==168)&&
     !(bytes[0]==198&&(bytes[1]==18||bytes[1]==19)),invalid);
   }else Util.Require((bytes[0]&0xe0)==0x20,invalid);
   return new Reading{Ip=ip.ToString(),Country=Regex.IsMatch(country??"",@"\A[A-Z]{2}\z")?country:"未知",At=DateTime.Now};
  }
  public static Reading Parse(string data){
   var ips=Regex.Matches(data,@"(?m)^ip=([a-fA-F0-9.:]+)\r?$");
   string code=Regex.Match(data,@"(?m)^loc=([A-Z]{2})\r?$").Groups[1].Value;
   Util.Require(ips.Count==1&&code!="","Cloudflare 没有返回有效的 IP 与地区。");
   return From(ips[0].Groups[1].Value,code);
  }
 }
 // Preserve the provider's score and the distinction between "false" and
 // "not checked". No local heuristic score and no platform eligibility claims.
 internal sealed class Quality {
  public int? Score;
  public bool Incomplete,Historical;
  public string Type,Network,Blacklist;
  public List<string> Flags=new List<string>(),Reasons=new List<string>();
  public string Grade(){
   return !Score.HasValue?"未提供":Score>=90?"很高":Score>=75?"较高":Score>=60?"一般":Score>=40?"偏低":"较低";
  }
  static string Label(Map data,string key,int limit){
   object value;
   if(data==null||!data.TryGetValue(key,out value)||!(value is string))return "";
   string text=Regex.Replace((string)value,@"[\p{Cc}\p{Cf}\p{Zl}\p{Zp}]"," ").Trim();
   return text.Length<=limit?text:text.Substring(0,limit)+"…";
  }
  static int? Number(Map map,string key,int min,int max){
   object value;
   if(map==null||!map.TryGetValue(key,out value)||!(value is int))return null;
   return (int)value>=min&&(int)value<=max?(int?)value:null;
  }
  static bool? Flag(Map map,string key){
   object v;if(map==null||!map.TryGetValue(key,out v)||!(v is bool))return null;
   return (bool)v;
  }
  internal static Reading Parse(string json){
   Map obj;
   try{obj=Util.Read<Map>(json);}catch{throw new InvalidOperationException("纯净度接口返回格式异常，请稍后再试或仅查询 IP。");}
   Util.Require(obj!=null&&!obj.ContainsKey("error")&&obj.S("ip")!="","未取得有效的纯净度数据，可改用「仅查 IP」。");
   var result=Reading.From(obj.S("ip"),obj.M("location").S("country_code"));
   var q=new Quality();result.Quality=q;
   q.Score=Number(obj,"score",0,100);
   q.Incomplete=Flag(obj,"data_complete")!=true||Flag(obj,"degraded")==true||!q.Score.HasValue||result.Country=="未知"||obj.A("missing").Any();
   q.Historical=!String.IsNullOrWhiteSpace(obj.S("data_as_of"));
   switch(obj.S("type")){
    case "residential":q.Type="住宅宽带";break;
    case "datacenter":q.Type="数据中心";break;
    case "mobile":q.Type="移动网络";break;
    case "vpn":q.Type="VPN";break;
    case "proxy":q.Type="代理";break;
    case "tor":q.Type="Tor";break;
    default:q.Type="未知";q.Incomplete=true;break;
   }
   var net=obj.M("network");
   string carrier=Label(net,"isp",60);if(carrier=="")carrier=Label(net,"as_name",60);
   q.Network=(Label(net,"asn",18)+"  "+carrier).Trim();if(q.Network=="")q.Network="未提供";
   var flags=obj.M("flags");
   foreach(var pair in new[]{new[]{"proxy","代理"},new[]{"vpn","VPN"},new[]{"tor","Tor"},new[]{"datacenter","机房"},new[]{"mobile","移动"}}){
    var found=Flag(flags,pair[0]);
    if(!found.HasValue)q.Incomplete=true;
    if(found==true)q.Flags.Add(pair[1]);
   }
   var bl=obj.M("blacklist");int? total=Number(bl,"checked",1,10000),hits=Number(bl,"listed",0,10000);
   if(!total.HasValue||!hits.HasValue||hits>total||Flag(obj,"degraded")==true){
    q.Blacklist="未完成";q.Incomplete=true;
   }else q.Blacklist="命中 "+hits+" / "+total;
   foreach(var f in obj.A("factors").OfType<Map>()){
    var points=Number(f,"points",-100,0);var label=Label(f,"label",54);
    if(points<0&&label!="")q.Reasons.Add(points+"   "+label);
    if(q.Reasons.Count==5)break;
   }
   return result;
  }
 }
}

using Microsoft.Win32;
using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.NetworkInformation;
using System.Net.Sockets;
using System.Runtime.InteropServices;
using System.Text.RegularExpressions;

namespace PureIP {
 // A snapshot only. Reading it never connects to a listener, resolves a host
 // or runs an automatic proxy configuration script.
 internal sealed class VpnSource {
  internal string Title="",Source="",Owner="",Hint="",Adapter="",Binding="",Routes="";
  internal int Port,Pid,Index;
  internal IPAddress Address;
  internal bool Suggested,Wildcard,IPv6;
  internal bool IsAdapter{get{return Adapter!="";}}
  internal string Endpoint(){return IsAdapter?Adapter:(IPv6?"[::1]:":"127.0.0.1:")+Port;}
  internal LocalRoute Create(string kind){
   Util.Require(IsAdapter?kind=="direct":kind=="http"||kind=="socks5","此出口不支持所选接入方式。");
   var label=Title+(IsAdapter?"":" · "+Port);
   return new LocalRoute{Kind=kind,Port=IsAdapter?0:Port,IPv6=IPv6,Adapter=Adapter,Binding=Binding,Name=label.Length<=64?label:label.Substring(0,64)};
  }
  internal bool Matches(LocalRoute route){
   return (IsAdapter?route.Kind=="direct"&&Util.Same(Adapter,route.Adapter):route.Kind!="direct"&&Port==route.Port&&IPv6==route.IPv6)&&
    (String.IsNullOrEmpty(route.Binding)||Binding==route.Binding);
  }
 }
 internal sealed class VpnDiscovery {
  internal List<VpnSource> Items=new List<VpnSource>();
  internal List<string> Clients=new List<string>();
  internal List<string> Warnings=new List<string>();
  internal IEnumerable<VpnSource> Suggested{get{return Items.Where(s=>s.Suggested);}}
  internal VpnSource Find(LocalRoute v){return Items.FirstOrDefault(s=>s.Matches(v));}
  internal static string Identity(string prefix,string value){
   return String.IsNullOrWhiteSpace(value)?"":Util.Hash(prefix+"|"+value.ToUpperInvariant());
  }
  // Product names improve labels. They cannot authorize an endpoint or
  // select a protocol. Unknown clients can be picked by their owning EXE.
  internal static string Client(string path){
   string name=Path.GetFileNameWithoutExtension(path);
   if(String.IsNullOrEmpty(name))return "";
   if(Regex.IsMatch(name,@"(?i)^(?:verge-mihomo|mihomo(?:[-.].+)?|clash(?:[.-].*)?|flclash(?:core)?|clashmeta|clashx|clashnyanpasu|clashforwindows)$"))return name;
   if(Regex.IsMatch(name,@"(?i)^(?:v2rayn?|xray|sing[-_]?box|hiddify(?:next|core)?|nekoray(?:_core)?|nekobox(?:_core)?|shadowsocks(?:r)?|ss[-_]?local|ssr[-_]?local|trojan(?:-go)?|naive|gost|qv2ray|brook|outline(?:-client)?|wireguard|openvpn(?:-gui|-connect)?|tailscale[d]?|zerotier[-_]?one(?:_x64)?|warp-svc|cloudflare warp|nordvpn|protonvpn|expressvpn|mullvad(?:-daemon)?|forticlient|vpnui|easyconnect|netbird)(?:[-_.](?:windows|amd64|arm64|x64|64|32|core|gui))*$"))return name;
   return "";
  }
  [StructLayout(LayoutKind.Sequential)]
  struct UserProxy {internal int Detect;internal IntPtr Script,Server,Bypass;}
  [DllImport("winhttp.dll",SetLastError=true)]static extern bool WinHttpGetIEProxyConfigForCurrentUser(out UserProxy value);
  [DllImport("kernel32.dll")]static extern IntPtr GlobalFree(IntPtr address);
  static string SystemProxy(){
   UserProxy data;
   if(!WinHttpGetIEProxyConfigForCurrentUser(out data))return "";
   try{return data.Server==IntPtr.Zero?"":Marshal.PtrToStringUni(data.Server);}
   finally{foreach(var item in new[]{data.Script,data.Server,data.Bypass})if(item!=IntPtr.Zero)GlobalFree(item);}
  }
  internal sealed class Hint {
   internal string Kind,Source;
   internal bool Localhost;
  }
  static int SocketKey(int port,bool ipv6){return port+(ipv6?65536:0);}
  internal static Dictionary<int,Hint> Hints(string system,params string[] environment){
   var result=new Dictionary<int,Hint>();
   Action<string,string> add=(raw,label)=>{
    if(String.IsNullOrWhiteSpace(raw)||raw.Length>4096)return;
    foreach(var item in raw.Split(new[]{';',' ','\t'},StringSplitOptions.RemoveEmptyEntries)){
     var m=Regex.Match(item,@"\A(?:(http|https|socks|socks5)=)?(?:(http|socks|socks5|socks5h)://)?(127\.0\.0\.1|localhost|\[::1\]):([0-9]{1,5})/?\z",RegexOptions.IgnoreCase|RegexOptions.CultureInvariant);
     if(!m.Success)continue;
     int port=Int32.Parse(m.Groups[4].Value);
     if(port==0||port>65535)continue;
     string scheme=m.Groups[2].Success?m.Groups[2].Value:m.Groups[1].Value;
     int key=SocketKey(port,m.Groups[3].Value=="[::1]");
     if(!result.ContainsKey(key))result.Add(key,new Hint{Kind=scheme.StartsWith("socks",StringComparison.OrdinalIgnoreCase)?"socks5":"http",Source=label,Localhost=Util.Same(m.Groups[3].Value,"localhost")});
    }
   };
   add(system,"系统代理");
   foreach(var value in environment)add(value,"环境变量");
   return result;
  }
  internal static IEnumerable<VpnSource> Ports(IEnumerable<Catalog.Listener> listeners,Func<int,string> pathFor,Dictionary<int,Hint> hints,Engine engine,IEnumerable<int> reserved){
   var skip=new HashSet<int>(reserved.Concat(engine.Ports)){engine.Port,engine.HttpPort};
   var paths=new Dictionary<int,string>();
   var groups=listeners.Where(l=>l.Local&&l.Port>0&&l.Port<=65535&&!skip.Contains(l.Port)).ToLookup(l=>SocketKey(l.Port,l.IPv6));
   foreach(var group in groups){
    var owners=group.Select(l=>l.Pid).Distinct().ToArray();
    if(owners.Length!=1||owners[0]<=4||owners[0]==engine.ServerPid)continue;
    int pid=owners[0];string path;
    if(!paths.TryGetValue(pid,out path))paths[pid]=path=pathFor(pid);
    if(String.IsNullOrWhiteSpace(path)||!Catalog.AllowedProvider(path,engine,pid))continue;
    string label=Client(path);Hint hint;
    bool specified=hints.TryGetValue(group.Key,out hint);
    var first=group.First();
    // Resolve the literal localhost locally. Keep explicit 127.0.0.1 hints
    // scoped to IPv4, and never suggest a different owner on the other family.
    if(!specified&&first.IPv6&&!groups.Contains(first.Port))
     specified=hints.TryGetValue(first.Port,out hint)&&hint.Localhost;
    bool likely=label!=""&&!Regex.IsMatch(label,@"(?i)^(wireguard|openvpn.*|vpnui|forticlient|easyconnect|zerotier.*|netbird)$");
    yield return new VpnSource{Title=label!=""?label:Path.GetFileNameWithoutExtension(path),Owner=Path.GetFileName(path),
     Source=specified?hint.Source:label!=""?"客户端进程":"本机进程",Hint=specified?hint.Kind:"",
     Port=first.Port,IPv6=first.IPv6,Pid=pid,Binding=Identity("exe",path),Wildcard=group.Any(x=>x.Address==0),Suggested=specified||likely};
   }
  }
  [DllImport("iphlpapi.dll")]static extern uint GetIpForwardTable([Out] byte[] data,ref int size,bool sort);
  // MIB_IPFORWARDROW has fourteen DWORDs. Destination and netmask use
  // network byte order. An OpenVPN-style pair of /1 routes also covers IPv4.
  internal static Dictionary<int,int> RouteFlags(byte[] table){
   var result=new Dictionary<int,int>();
   if(table==null||table.Length<4)return result;
   int count=BitConverter.ToInt32(table,0);
   if(count<0||count>(table.Length-4)/56)return result;
   for(int i=0,k=4;i<count;i++,k+=56){
    int index=BitConverter.ToInt32(table,k+16),type=BitConverter.ToInt32(table,k+20);
    if(index<=0||type==2)continue;
    int bits;result.TryGetValue(index,out bits);
    int dest=BitConverter.ToInt32(table,k),mask=BitConverter.ToInt32(table,k+4);
    if(mask==0&&dest==0)bits|=1;
    if(mask==128&&dest==0)bits|=2;
    if(mask==128&&dest==128)bits|=4;
    result[index]=bits;
   }
   return result;
  }
  static Dictionary<int,int> Routes(){
   byte[] data=null;int size=0;
   for(int i=0;i<4;i++){
    uint status=GetIpForwardTable(data,ref size,false);
    if(status==0)return RouteFlags(data);
    if(status!=122||size<4||size>16777216)break;
    data=new byte[size];
   }
   return new Dictionary<int,int>();
  }
  internal static string Describe(int flags){
   return (flags&1)!=0?"有 IPv4 默认路由":(flags&6)==6?"有两条 IPv4 半区路由":"未见 IPv4 全网路由";
  }
  static Dictionary<string,int> AdapterFlags(){
   var types=new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase);
   try{
    using(var root=Registry.LocalMachine.OpenSubKey(@"SYSTEM\CurrentControlSet\Control\Class\{4d36e972-e325-11ce-bfc1-08002be10318}")){
     if(root==null)return types;
     foreach(var key in root.GetSubKeyNames().Where(k=>Regex.IsMatch(k,@"^\d{4}$"))){
      try{using(var child=root.OpenSubKey(key)){
       if(child==null)continue;
       var id=child.GetValue("NetCfgInstanceId") as string;
       if(!String.IsNullOrEmpty(id))types[id]=Convert.ToInt32(child.GetValue("Characteristics",0));
      }}catch(UnauthorizedAccessException){}catch(System.Security.SecurityException){}catch(FormatException){}
     }
    }
   }catch(UnauthorizedAccessException){}catch(System.Security.SecurityException){}
   return types;
  }
  internal static string Driver(string name,string description,NetworkInterfaceType type,int flags,string managed){
   if(String.IsNullOrWhiteSpace(name)||Util.Same(name,managed)||type==NetworkInterfaceType.Loopback||type==NetworkInterfaceType.Wireless80211||(flags&4)!=0)return "";
   string value=type==NetworkInterfaceType.Ethernet&&(flags&1)==0?description:name+" "+description;
   if(Regex.IsMatch(value,@"(?i)loopback|filter|scheduler|调度程序|内核调试|teredo|6to4|isatap|pppoe|bluetooth|wi-fi direct|virtualbox|vmware|hyper-v|vethernet|docker|wsl\b|kernel debug"))return "";
   if(type==NetworkInterfaceType.Ppp||Regex.IsMatch(description,@"(?i)WAN Miniport \((?:SSTP|IKEV2|L2TP|PPTP)\)"))return "Windows VPN / PPP";
   if(Regex.IsMatch(value,@"(?i)wireguard|nordlynx"))return "WireGuard";
   if(Regex.IsMatch(value,@"(?i)openvpn|tap-windows|ovpn-dco"))return "OpenVPN / TAP";
   if(Regex.IsMatch(value,@"(?i)tailscale|zerotier|netbird|radmin vpn"))return "组网适配器";
   if(Regex.IsMatch(value,@"(?i)wintun|anyconnect|cisco secure client|fortinet|sangfor|easyconnect|globalprotect|cloudflare|protonvpn|\bwarp\b|虚拟专用|vpn|tunnel")||
    type==NetworkInterfaceType.Tunnel||(int)type==53)return "VPN / 隧道";
   return (flags&1)!=0?"虚拟网卡":"";
  }
  internal static bool UsableAddress(IPAddress ip){
   if(ip==null||IPAddress.IsLoopback(ip)||ip.Equals(IPAddress.Any)||ip.Equals(IPAddress.IPv6Any))return false;
   var raw=ip.GetAddressBytes();
   return ip.AddressFamily==AddressFamily.InterNetwork?raw[0]!=0&&raw[0]!=127&&raw[0]<224&&!(raw[0]==169&&raw[1]==254):
    ip.AddressFamily==AddressFamily.InterNetworkV6&&!ip.IsIPv6LinkLocal&&!ip.IsIPv6Multicast&&!ip.IsIPv4MappedToIPv6;
  }
  internal static List<VpnSource> Adapters(string current){
   var items=new List<VpnSource>();var types=AdapterFlags();var routes=Routes();
   foreach(var nic in NetworkInterface.GetAllNetworkInterfaces()){
    if(nic.OperationalStatus!=OperationalStatus.Up)continue;
    int flags;types.TryGetValue(nic.Id,out flags);
    string label=Driver(nic.Name,nic.Description,nic.NetworkInterfaceType,flags,current);
    if(label=="")continue;
    try{
     var properties=nic.GetIPProperties();
     var ips=properties.UnicastAddresses.Where(u=>u.DuplicateAddressDetectionState==DuplicateAddressDetectionState.Preferred||u.DuplicateAddressDetectionState==DuplicateAddressDetectionState.Deprecated)
      .OrderByDescending(u=>u.DuplicateAddressDetectionState==DuplicateAddressDetectionState.Preferred).Select(u=>u.Address).Where(UsableAddress).ToArray();
     if(ips.Length==0)continue;
     var ipv4=ips.FirstOrDefault(ip=>ip.AddressFamily==AddressFamily.InterNetwork);
     int index;
     if(ipv4==null){var v6=properties.GetIPv6Properties();if(v6==null)continue;index=v6.Index;}
     else{var v4=properties.GetIPv4Properties();if(v4==null)continue;index=v4.Index;}
     int bits;
     string note=ipv4==null?"仅 IPv6":routes.TryGetValue(index,out bits)?Describe(bits):"未读取到 IPv4 路由";
     var selected=ipv4??ips[0];
     items.Add(new VpnSource{Title=nic.Name,Adapter=nic.Name,Owner=nic.Description,Source=label,Routes=note,Index=index,
      Suggested=label!="虚拟网卡",Address=selected,IPv6=ipv4==null,Binding=Identity("nic",nic.Id)});
    }catch(NetworkInformationException){}
   }
   return items;
  }
  internal static VpnDiscovery Read(Engine engine,IEnumerable<string> running,IEnumerable<int> reserved){
   var list=new VpnDiscovery();string proxy="";
   try{proxy=SystemProxy();}catch{list.Warnings.Add("无法读取系统代理");}
   try{
    var hints=Hints(proxy,Environment.GetEnvironmentVariable("HTTP_PROXY"),Environment.GetEnvironmentVariable("HTTPS_PROXY"),Environment.GetEnvironmentVariable("ALL_PROXY"));
    var ports=Ports(Catalog.TcpListeners().Concat(Catalog.TcpListeners(true)),Catalog.ProcessPath,hints,engine,reserved);
    list.Items.AddRange(ports.OrderByDescending(x=>x.Hint!="").ThenBy(x=>x.Title).ThenBy(x=>x.Port));
    var skip=new HashSet<int>(reserved.Concat(engine.Ports)){engine.Port,engine.HttpPort};
    var names=ProcessTree.Names();
    foreach(var group in Catalog.TcpListeners(false,true).Concat(Catalog.TcpListeners(true,true)).Where(x=>x.Local&&x.Port>0&&!skip.Contains(x.Port)).GroupBy(x=>SocketKey(x.Port,x.IPv6))){
     if(group.Count()!=1)continue;
     var item=group.Single();string name;
     if(list.Items.Any(s=>s.Port==item.Port&&s.IPv6==item.IPv6)||!names.TryGetValue(item.Pid,out name))continue;
     var service=Catalog.ServiceListener(item,name,engine);
     if(service!=null&&Catalog.ProcessPath(item.Pid)=="")list.Items.Add(service);
    }
   }catch{list.Warnings.Add("无法读取本机监听端口");}
   try{list.Items.AddRange(Adapters(engine.Device).OrderBy(x=>x.Title));}catch{list.Warnings.Add("无法读取网卡信息");}
   list.Clients=running.Select(Client).Where(s=>s!=""&&(engine.ServerPid==0||!Regex.IsMatch(s,@"(?i)^(verge-mihomo|clash-verge.*)$")))
    .Distinct(StringComparer.OrdinalIgnoreCase).Where(s=>!list.Items.Any(x=>Util.Same(x.Title,s))).OrderBy(s=>s).ToList();
   return list;
  }
 }
}

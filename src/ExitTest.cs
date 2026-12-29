using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading;
using System.Diagnostics;
using System.Collections.Generic;
using System.Net;
using System.Net.Sockets;
using System.Net.Security;
using System.Security.Authentication;
using System.Windows;
using System.Windows.Controls;
using Map=System.Collections.Generic.Dictionary<string,object>;
namespace PureIP {
 internal sealed class Reading {
  public string Ip,Country;
  public DateTime At;
  public static Reading Parse(string data){
   string raw=Regex.Match(data,@"(?m)^ip=([a-fA-F0-9.:]+)\r?$").Groups[1].Value;
   string code=Regex.Match(data,@"(?m)^loc=([A-Z]{2})\r?$").Groups[1].Value;
   IPAddress ip;Util.Require(IPAddress.TryParse(raw,out ip)&&!IPAddress.IsLoopback(ip)&&code!=""&&!ip.IsIPv6LinkLocal,"检测服务没有返回有效的 IP 与地区。");
   return new Reading{Ip=ip.ToString(),Country=code,At=DateTime.Now};
  }
 }
 internal static class ExitTest {
  // No persistent test listener or change to the primary controller. We only
  // pass the selected standalone outbound to the temporary core in memory.
  static string Unquote(string text){
   string t=text.Trim();
   if(t.StartsWith("\""))return Util.Read<string>(t);
   if(t.StartsWith("'")&&t.EndsWith("'"))return t.Substring(1,t.Length-2).Replace("''","'");
   return t;
  }
  public static string Selected(string yaml,string name){
   var match=Regex.Match(yaml,@"(?m)^proxies: *\r?\n");
   Util.Require(match.Success&&Engine.Usable(name),"此线路没有可用的独立节点。");
   string items=yaml.Substring(match.Index+match.Length);
   string first=items.StartsWith("  - ")?"  ":"";
   int end=Regex.Match(items,@"(?m)^[a-zA-Z0-9_-]+:").Index;
   if(end>0)items=items.Substring(0,end);
   var blocks=Regex.Split(items,"(?m)(?=^"+first+"- )");
   foreach(string raw in blocks){
    if(raw.Trim()=="")continue;
    string b=raw.EndsWith("\n")?raw:raw+"\n";
    if(first.Length!=0)b=Regex.Replace(b,@"(?m)^  ","");
    if(b.StartsWith("- {")){
     Map obj;try{obj=Util.Read<Map>(b.Substring(2));}catch{continue;}
     if(obj.S("name")!=name)continue;
     Util.Require(!obj.ContainsKey("dialer-proxy")&&!obj.ContainsKey("interface-name")&&obj.S("type")!="direct","暂不支持独立检测链式或绑定网卡的订阅节点。");
    }else{
     var k=Regex.Match(b,@"(?m)^(?:- |  )name: +([^\r\n]+)");
     if(!k.Success||Unquote(k.Groups[1].Value)!=name)continue;
     Util.Require(!Regex.IsMatch(b,@"(?m)^(?:- |  )(?:dialer-proxy|interface-name|routing-mark|<<):|^(?:- |  )type:\s*(direct|reject|dns)\s*$"),"不支持独立检测特殊出站，请在连接检查中核对。");
    }
    Util.Require(b.StartsWith("- ")&&!Regex.IsMatch(b,@"(?m)^(?!- |  |\r?$).+"),"不支持的节点格式。");
    return b;
   }
   throw new InvalidOperationException("当前节点没有独立的本机配置，可能来自动态提供器。已取消检测。");
  }
  static string Core(){
   foreach(var p in Process.GetProcessesByName("clash-verge"))using(p){
    string path=Catalog.ProcessPath(p.Id);if(path=="")continue;
    string candidate=Path.Combine(Path.GetDirectoryName(path),"verge-mihomo.exe");
    if(File.Exists(candidate))return candidate;
   }
   throw new InvalidOperationException("请先打开 Clash Verge。");
  }
  static string Header(Stream s){
   var t=new StringBuilder();
   while(t.Length<12288){
    int c=s.ReadByte();if(c<0)throw new IOException();t.Append((char)c);
    int n=t.Length;if(n>=4&&t[n-4]=='\r'&&t[n-3]=='\n'&&t[n-2]=='\r'&&t[n-1]=='\n')return t.ToString();
   }
   throw new IOException();
  }
  static string Body(Stream s,string header){
   using(var ms=new MemoryStream()){
    byte[] buf=new byte[2048];int n;
    while((n=s.Read(buf,0,buf.Length))>0){ms.Write(buf,0,n);if(ms.Length>32768)throw new IOException();}
    string data=Encoding.ASCII.GetString(ms.ToArray());
    if(header.IndexOf("Transfer-Encoding: chunked",StringComparison.OrdinalIgnoreCase)<0)return data;
    var decoded=new StringBuilder();int pos=0;
    while(pos<data.Length){
     int e=data.IndexOf("\r\n",pos,StringComparison.Ordinal);if(e<0)throw new IOException();
     int len=Convert.ToInt32(data.Substring(pos,e-pos).Split(';')[0],16);pos=e+2;
     if(len==0)break;decoded.Append(data,pos,len);pos+=len+2;
    }
    return decoded.ToString();
   }
  }
  static Reading Trace(int port,string auth,Control test,string expected){
   const string host="www.cloudflare.com";
   using(var tcp=new TcpClient(AddressFamily.InterNetwork)){
    tcp.ReceiveTimeout=10000;tcp.SendTimeout=5000;tcp.Connect(IPAddress.Loopback,port);
    using(var abort=new Timer(_=>{try{tcp.Close();}catch{}},null,16500,Timeout.Infinite))
    using(var net=tcp.GetStream()){
     string user=Convert.ToBase64String(Encoding.ASCII.GetBytes(auth));
     byte[] hello=Encoding.ASCII.GetBytes("CONNECT "+host+":443 HTTP/1.1\r\nHost: "+host+":443\r\nProxy-Authorization: Basic "+user+"\r\n\r\n");
     net.Write(hello,0,hello.Length);Util.Require(Header(net).StartsWith("HTTP/1.1 200 "),"检测端口未建立通道。");
     using(var tls=new SslStream(net,false)){
      tls.AuthenticateAsClient(host,null,SslProtocols.Tls12,false);
      int source=((IPEndPoint)tcp.Client.LocalEndPoint).Port;
      bool hit=test.Call("/connections").A("connections").OfType<Map>().Any(x=>x.M("metadata").N("sourcePort")==source&&x.A("chains").OfType<string>().FirstOrDefault()==expected);
      Util.Require(hit,"无法确认请求确实经过指定线路，已丢弃结果。");
      byte[] request=Encoding.ASCII.GetBytes("GET /cdn-cgi/trace HTTP/1.1\r\nHost: "+host+"\r\nCache-Control: no-cache\r\nConnection: close\r\nAccept-Encoding: identity\r\nUser-Agent: CX-PureIP/"+ProductVersion.Value+"\r\n\r\n");
      tls.Write(request,0,request.Length);
      var header=Header(tls);Util.Require(header.StartsWith("HTTP/1.1 200 "),"检测服务无有效响应。");
      return Reading.Parse(Body(tls,header));
     }
    }
   }
  }
  public static Reading Run(string outbound,string name,string binary,Func<int,string,Control,string,Reading> check){
   int port=0;
   string pipe=@"\\.\pipe\verge-mihomo-production-"+Guid.NewGuid().ToString("N")+Util.Id();
   string auth="cx:"+Guid.NewGuid().ToString("N");
   string common="mode: rule\nbind-address: 127.0.0.1\nallow-lan: false\nlog-level: silent\nexternal-controller-pipe: "+pipe+"\ntun:\n  enable: false\nfind-process-mode: off\nprofile:\n  store-selected: false\n  store-fake-ip: false\n";
   string init=Convert.ToBase64String(Util.U8.GetBytes(common+"rules:\n- MATCH,REJECT\n"));

   string work=Path.Combine(Util.Root,"probe-"+Guid.NewGuid().ToString("N"));
   Process child=null;
   try{
    Directory.CreateDirectory(work);
    child=Process.Start(new ProcessStartInfo(binary,"-d \""+work+"\" -config "+init){UseShellExecute=false,CreateNoWindow=true,WorkingDirectory=Path.GetDirectoryName(binary)});
    var api=new Control(common);
    bool ready=false;
    for(int i=0;i<5&&!child.HasExited;i++){
     try{api.Call("/version");ready=true;break;}catch(TimeoutException){}
    }
    Util.Require(ready,"临时检测内核未能启动。");
    // Allocate after launch so the child cannot inherit the reserved socket.
    var hold=new TcpListener(IPAddress.Loopback,0);
    try{hold.Start();port=((IPEndPoint)hold.LocalEndpoint).Port;}finally{hold.Stop();}
    string live=common+"mixed-port: "+port+"\nauthentication:\n- "+Layer.Quote(auth)+"\nproxies:\n"+outbound+"rules:\n- "+Layer.Quote("MATCH,"+name)+"\n";
    api.StartIsolated(live,pipe);
    var cfg=api.Call("/configs");
    for(int i=0;cfg.N("mixed-port")!=port&&i<10;i++){Thread.Sleep(110);cfg=api.Call("/configs");}
#if TRACEPROBE
    Console.WriteLine("expected "+port+" actual "+cfg.S("mixed-port")+" matches="+api.Call("/rules").A("rules").OfType<Map>().Any(r=>r.S("proxy")==name)+" existing="+api.Call("/proxies").M("proxies").ContainsKey(name));
#endif
    Util.Require(cfg.N("mixed-port")==port&&!cfg.B("allow-lan")&&!cfg.M("tun").B("enable")&&!child.HasExited,"未能隔离检测环境。"+(cfg.N("mixed-port")==port?"":" 端口异常。")+(cfg.M("tun").B("enable")?" TUN 异常。":""));
    return check(port,auth,api,name);
   }finally{
    if(child!=null){
     try{if(!child.HasExited){child.Kill();child.WaitForExit(2500);}}finally{child.Dispose();}
    }
    try{
     if(Directory.Exists(work)&&(File.GetAttributes(work)&FileAttributes.ReparsePoint)==0){
      string cache=Path.Combine(work,"cache.db");if(File.Exists(cache))File.Delete(cache);
      Directory.Delete(work,false);
     }
    }catch{}
   }
  }
  public static Reading Verify(Session current,Plan plan,string key,string expected){
   current.Profile.Check();
   var yaml=Profile.Text(current.Profile.Config);
   Util.Require(Util.Hash(yaml)==current.ConfigHash,"配置已更新，请刷新后重试。");
   var api=new Control(yaml);var now=api.Inspect(false);
   var resolved=key=="default"?plan.Default:key;
   Func<Engine,string> leaf=e=>e.Resolve(resolved);
   Util.Require(leaf(now)==expected,"节点已变动，请按 F5 更新后重试。");
   string outbound,name;
   if(expected.StartsWith("local:")){
    LocalRoute l=plan.Locals.First(x=>x.Key()==expected);Catalog.Test(l,now,false);outbound="- "+Util.J(l.Definition())+"\n";name=l.Alias();
   }else{
    Util.Require(now.Exits.ContainsKey(expected)&&!now.Exits[expected].IsGroup,"当前没有单一出口。");
    outbound=Selected(yaml,expected);name=expected;
   }
   var result=Run(outbound,name,Core(),Trace);
   current.Profile.Check();
   Util.Require(leaf(api.Inspect(false))==expected&&Util.Hash(Profile.Text(current.Profile.Config))==current.ConfigHash,"检测期间线路已切换，结果已作废。");
   return result;
  }
 }
 internal partial class MainWindow {
  internal Dictionary<string,Reading> readings=new Dictionary<string,Reading>();
  bool testing;
  string MeasureKey(string key){
   var leaf=ExitName(key);
   if(leaf.StartsWith("local:")){
    var v=plan.Locals.FirstOrDefault(x=>x.Key()==leaf);if(v!=null)leaf+=v.Kind+"|"+v.Address();
   }
   return (session==null?"":session.ConfigHash)+"|"+leaf;
  }
  string Measurement(string key){
   Reading r;if(!readings.TryGetValue(MeasureKey(key),out r)||DateTime.Now-r.At>TimeSpan.FromMinutes(10))return null;
   return r.Ip+" · "+r.Country;
  }
  void CheckExit(string key){
   Util.Require(!testing&&!busy,"检测或加载正在进行中，请稍候。");
   string expected=ExitName(key);var current=session;var copy=Util.Clone(plan);string cacheKey=MeasureKey(key);
   Util.Require(current!=null&&expected!=""&&(Engine.Usable(expected)||expected.StartsWith("local:")),"未找到可检测的单一出口。");
   Reading known;string previous=readings.TryGetValue(cacheKey,out known)?"上次检测   "+known.Ip+"  ·  "+known.Country+"   "+known.At.ToString("HH:mm:ss")+"\n\n":"";
   Confirm("核实出口 IP",previous+Resolved(key)+"\n\n临时启动隔离内核，单独通过这条线路访问 Cloudflare 查询公网 IP 和地区。不会切换 Clash 节点。结果只代表本次测试，无法证明所有应用的出口或 Google 地区资格。","开始检测",()=>{
    testing=true;var note=Para("正在检测 "+NodeText(key)+"，完成后自动释放临时内核。",14);
    Dialog("核实出口 IP",note,null,Btn("后台检测",CloseDialog),457);var progress=dialog;
    BackgroundJob(()=>ExitTest.Verify(current,copy,key,expected),r=>{
     testing=false;readings[cacheKey]=r;
     if(dialog==progress||dialog==null){
      Draw();
      Notify("实测出口   "+r.Ip+"\n地区   "+r.Country+"    ·    "+r.At.ToString("HH:mm:ss")+"\n\n结果来自 Cloudflare，仅在内存显示，不写入历史备份。节点标注地区可能与实际结果不同。");
     }
    },e=>{testing=false;if(dialog==progress||dialog==null){CloseDialog();Notify(e is InvalidOperationException?e.Message:"没有取得可核实的 IP。请检查该线路的连通性或稍后重试。");}});
   });
  }
 }
}

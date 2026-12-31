using System;
using System.Collections.Generic;
using System.Linq;
using System.Threading;
using System.Text;
using System.Text.RegularExpressions;
using System.IO;
using System.IO.Pipes;
using System.Runtime.InteropServices;
using Microsoft.Win32.SafeHandles;
using Map=System.Collections.Generic.Dictionary<string,object>;

namespace PureIP {
 internal sealed class Control {
  readonly string pipe;
  int serverPid;
  internal int ServerPid{get{return serverPid;}}
  [DllImport("kernel32.dll",SetLastError=true)]
  static extern bool GetNamedPipeServerProcessId(SafePipeHandle handle,out int pid);
  public Control(string yaml){
   var m=Regex.Match(yaml,@"(?m)^external-controller-pipe: *\\\\\.\\pipe\\verge-mihomo-(?:sidecar-release|production)-([a-fA-F0-9]{32,128})\s*$");
   Util.Require(m.Success,"未找到 Clash Verge 的本机管理管道。请先启动支持命名管道的 Windows 版 Clash Verge。");
   pipe="verge-mihomo-production-"+m.Groups[1].Value;
  }
  public void StartIsolated(string yaml,string expectedPipe){
   Util.Require(this.pipe==expectedPipe.Substring(@"\\.\pipe\".Length)&&new Control(yaml).pipe==this.pipe&&yaml.Contains("allow-lan: false\n")&&yaml.Contains("tun:\n  enable: false\n")&&yaml.Contains("authentication:\n- 'cx:"),"无法验证独立检测管道。");
   Exchange("/configs?force=true",Util.J(new{path="",payload=yaml}));
  }
  public void Reload(string yaml){Call("/configs?force=false",Util.J(new{path="",payload=yaml}));}
  public Map Call(string path,string body=null){
   Util.Require((body==null&&new[]{"/configs","/proxies","/version","/rules","/connections"}.Contains(path))||(body!=null&&path=="/configs?force=false"),"不支持的本机操作。");
   return Exchange(path,body);
  }
  // A deliberate click can test one existing outbound. The destination is
  // fixed, with no browser cookies, account token or global selection changes.
  public int Latency(string exit){
   Util.Require(Engine.Usable(exit)&&exit!="."&&exit!="..","所选节点不支持测速。");
   string path="/proxies/"+Uri.EscapeDataString(exit)+"/delay?url=https%3A%2F%2Fwww.gstatic.com%2Fgenerate_204&timeout=4200&expected=204";
   var result=Exchange(path,null);
   return result.N("delay");
  }
  Map Exchange(string path,string body){
   using(var p=new NamedPipeClientStream(".",pipe,PipeDirection.InOut,PipeOptions.Asynchronous,System.Security.Principal.TokenImpersonationLevel.Identification)){
    p.Connect(1400);
    int pid;
    if(GetNamedPipeServerProcessId(p.SafePipeHandle,out pid)){
     Util.Require(serverPid==0||serverPid==pid,"内核在读取期间重启，请刷新后重试。");
     serverPid=pid;
    }
    using(var timer=new Timer(_=>{try{p.Dispose();}catch{}},null,body==null?6500:24000,Timeout.Infinite)){
     var bdy=body==null?new byte[0]:Util.U8.GetBytes(body);
     var h=Encoding.ASCII.GetBytes((body==null?"GET ":"PUT ")+path+" HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\nAccept-Encoding: identity\r\nContent-Type: application/json\r\nContent-Length: "+bdy.Length+"\r\n\r\n");
     p.Write(h,0,h.Length);if(bdy.Length>0)p.Write(bdy,0,bdy.Length);
     using(var ms=new MemoryStream()){
      byte[] data=new byte[32768];int n;
      while((n=p.Read(data,0,data.Length))>0){ms.Write(data,0,n);if(ms.Length>33554432)throw new IOException();}
      byte[] b=ms.ToArray();var header=Encoding.ASCII.GetString(b,0,Math.Min(16384,b.Length));
      int off=header.IndexOf("\r\n\r\n",StringComparison.Ordinal);if(off<0)throw new IOException();
      header=header.Substring(0,off);off+=4;
      Util.Require(header.StartsWith(body==null?"HTTP/1.1 200 ":"HTTP/1.1 204 "),"Clash 未接受请求（"+Regex.Match(header,@"\b\d{3}\b").Value+"）。请检查规则模式、节点、Geo 数据和 DNS 配置。");
      if(body!=null)return null;
      if(header.IndexOf("Transfer-Encoding: chunked",StringComparison.OrdinalIgnoreCase)>=0){
       using(var content=new MemoryStream()){
        while(true){
         int end=Array.IndexOf<byte>(b,13,off);if(end<off)throw new IOException();
         int len=Convert.ToInt32(Encoding.ASCII.GetString(b,off,end-off),16);off=end+2;
         if(len==0)break;
         content.Write(b,off,len);off+=len+2;
        }
        return Util.Read<Map>(Util.U8.GetString(content.ToArray()));
       }
      }
      return Util.Read<Map>(Util.U8.GetString(b,off,b.Length-off));
     }
    }
   }
  }
  public Engine Inspect(bool flows=true,Engine previous=null){
   var e=new Engine();
   var cfg=Call("/configs");e.Mode=cfg.S("mode");e.Tun=cfg.M("tun").B("enable");e.Device=cfg.M("tun").S("device");e.Port=cfg.N("mixed-port");e.ProcessMode=cfg.S("find-process-mode");
   e.HttpPort=cfg.N("port");e.ServerPid=serverPid;
   e.Ports=new[]{"mixed-port","socks-port","port","tproxy-port","redir-port"}.Select(k=>cfg.N(k)).Where(n=>n>0).Distinct().ToList();
   e.Version=previous!=null?previous.Version:Call("/version").S("version");
   var proxies=Call("/proxies").M("proxies");
   foreach(var pair in proxies){
    var m=pair.Value as Map;
    var node=new Exit{Name=pair.Key,Type=m.S("type"),Now=m.S("now"),IsGroup=m.ContainsKey("all"),Delay=m.A("history").OfType<Map>().LastOrDefault().N("delay")};
    if(m.ContainsKey("udp"))node.Udp=m.B("udp");
    node.Members=m.A("all").OfType<string>().ToList();
    e.Exits[node.Name]=node;
   }
   if(previous!=null&&e.Exits.ContainsKey(previous.Main))e.Main=previous.Main;
   else{
   e.Rules=Call("/rules").A("rules").OfType<Map>().ToList();
   var eligible=e.Rules.Where(r=>!r.S("payload").Contains("PureIP_")&&Engine.Usable(r.S("proxy"))&&e.Exits.ContainsKey(r.S("proxy"))&&e.Exits[r.S("proxy")].IsGroup).ToList();
   var follow=eligible.LastOrDefault(r=>Util.Same(r.S("type"),"Match"))??eligible.FirstOrDefault(r=>r.S("type")=="DomainKeyword"&&Util.Same(r.S("payload"),"google"));
   e.Main=follow==null?e.Exits.Values.Where(x=>x.Type=="Selector"&&Engine.Usable(x.Name)).OrderByDescending(x=>x.Members.Count).Select(x=>x.Name).FirstOrDefault()??"":follow.S("proxy");
   }
   if(flows){
    foreach(var f in Call("/connections").A("connections").OfType<Map>()){
     var m=f.M("metadata");string proc=m.S("processPath"),inbound=m.S("inboundName");
     if(proc==""&&!inbound.StartsWith("PureIP-CLI-",StringComparison.Ordinal))continue;
     e.Flows.Add(new Flow{Path=proc,Inbound=inbound,Host=m.S("host"),Rule=f.S("rule"),Chain=f.A("chains").OfType<string>().Reverse().ToArray()});
    }
   }
   return e;
  }
 }
 internal class Profile {
  public static string DirectoryPath=Path.Combine(Environment.GetFolderPath(Environment.SpecialFolder.ApplicationData),"io.github.clash-verge-rev.clash-verge-rev");
  public string Uid,Title,Script,Config;
  public string Home(){return Path.Combine(Util.Root,Uid);}
  public static Profile Active(){
   string path=Path.Combine(DirectoryPath,"profiles.yaml");
   Util.Require(File.Exists(path),"未找到 Clash Verge 的配置文件。请先在 Clash Verge 选择订阅。");
   var data=File.ReadAllText(path,Util.U8);
   var uid=Regex.Match(data,@"(?m)^current: *([A-Za-z0-9_-]+) *\r?$").Groups[1].Value;
   Util.Require(uid!=""&&uid.Length<=100,"没有找到已启用的订阅。");
   var parts=Regex.Split(data,@"(?m)^- uid: *");
   var section=parts.SingleOrDefault(x=>x.StartsWith(uid+"\n")||x.StartsWith(uid+"\r\n"))??"";
   string id=Regex.Match(section,@"(?m)^    script: *([A-Za-z0-9_-]+) *\r?$").Groups[1].Value;
   var script=parts.SingleOrDefault(x=>x.StartsWith(id+"\n")||x.StartsWith(id+"\r\n"))??"";
   var filename=Regex.Match(script,@"(?m)^  file: *([A-Za-z0-9_-]+\.js) *\r?$").Groups[1].Value;
   Util.Require(id!=""&&id!="Script"&&filename==id+".js"&&Regex.Matches(data,@"(?m)^    script: *"+Regex.Escape(id)+@" *\r?$").Count==1,"该订阅没有独立的扩展脚本，已避免更改全局脚本。");
   var p=new Profile{Uid=uid,Title=Regex.Match(section,@"(?m)^  name: *(.*)$").Groups[1].Value.Trim().Trim('\'','"'),Config=Path.Combine(DirectoryPath,"clash-verge.yaml"),Script=Path.Combine(DirectoryPath,"profiles",filename)};
   Util.Require(File.Exists(p.Config)&&File.Exists(p.Script),"订阅尚未生成本地配置，请在 Clash Verge 中重新选中该订阅。");
   return p;
  }
  public static string Text(string path){return Util.U8.GetString(File.ReadAllBytes(path));}
  public void Check(){
   var cur=Active();Util.Require(cur.Uid==Uid&&cur.Script==Script&&cur.Config==Config,"Clash 当前订阅已更换，请刷新后重新选择。");
  }
 }
}

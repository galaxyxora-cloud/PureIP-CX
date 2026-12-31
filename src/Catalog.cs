using System;
using System.Collections.Generic;
using Microsoft.Win32;
using System.IO;
using System.Linq;
using System.Diagnostics;
using System.Text.RegularExpressions;
using System.Net.NetworkInformation;
using System.Net;
using System.Runtime.InteropServices;
using System.Net.Sockets;
using System.Text;

namespace PureIP {
 internal static class Catalog {
  static string Folder(Environment.SpecialFolder id){
   string native=Environment.GetEnvironmentVariable("ProgramW6432");
   if(id==Environment.SpecialFolder.ProgramFiles&&!String.IsNullOrWhiteSpace(native))return native;
   return Environment.GetFolderPath(id);
  }
  [DllImport("kernel32.dll",SetLastError=true)]internal static extern IntPtr OpenProcess(int access,bool inherit,int id);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]internal static extern bool QueryFullProcessImageName(IntPtr p,int flags,StringBuilder buffer,ref int length);
  [DllImport("kernel32.dll")]internal static extern bool CloseHandle(IntPtr handle);
  internal static string ProcessPath(int id){
   var h=OpenProcess(0x1000,false,id);if(h==IntPtr.Zero)return "";
   try{
    int length=2048;var buf=new StringBuilder(length);
    return QueryFullProcessImageName(h,0,buf,ref length)?buf.ToString():"";
   }finally{CloseHandle(h);}
  }
  static IEnumerable<RegistryKey> RegistryRoots(){
   foreach(var hive in new[]{RegistryHive.CurrentUser,RegistryHive.LocalMachine}){
    if(Environment.Is64BitOperatingSystem)using(var key=RegistryKey.OpenBaseKey(hive,RegistryView.Registry64)){yield return key;}
    using(var key=RegistryKey.OpenBaseKey(hive,RegistryView.Registry32)){yield return key;}
   }
  }
  static string Local=Folder(Environment.SpecialFolder.LocalApplicationData);
  public static bool SafeFolder(string exe){
   var dir=Path.GetDirectoryName(exe);
   if(String.IsNullOrWhiteSpace(dir)||dir.Length<=3||Util.Under(exe,Util.Sys("")))return false;
   foreach(var root in new[]{Local,Folder(Environment.SpecialFolder.ProgramFiles),Folder(Environment.SpecialFolder.ProgramFilesX86),Folder(Environment.SpecialFolder.UserProfile),Folder(Environment.SpecialFolder.DesktopDirectory),Path.Combine(Local,"Programs"),Path.GetTempPath().TrimEnd('\\')})if(Util.Same(dir,root))return false;
   return !Regex.IsMatch(dir,@"(?i)\\(bin|apps|applications|downloads|desktop|documents|users|programdata|programs|program files(?: \(x86\))?|common files|appdata|local|roaming|temp|桌面|下载|文档|软件|应用)$");
  }
  public static bool HelperAllowed(string path){
   if(String.IsNullOrWhiteSpace(path)||Blocked(path)||Util.Under(path,Util.Sys("")))return false;
   // A system shell or global interpreter can belong to many unrelated apps.
   return !Regex.IsMatch(Path.GetFileName(path),@"(?i)^(?:cmd|conhost|explorer|powershell(?:_ise)?|pwsh|bash|sh|wscript|cscript|mshta|wt|windowsterminal|wsl|python(?:w|[\d.]*)?|py|node|deno|javaw?|dotnet|ruby|php|git|ssh|curl|wget|chrome|msedge|firefox|msedgewebview2|code|cursor|antigravity)\.exe$");
  }
  internal static string Executable(string text){
   if(String.IsNullOrEmpty(text))return "";
   string s=Environment.ExpandEnvironmentVariables(text.Trim().TrimStart('"'));
   int end=s.IndexOf(".exe",StringComparison.OrdinalIgnoreCase);
   if(end<0||!Regex.IsMatch(s,@"^[A-Za-z]:\\"))return "";
   s=s.Substring(0,end+4);
   try{
    var drive=new DriveInfo(s.Substring(0,1));if(drive.DriveType!=DriveType.Fixed)return "";
    return File.Exists(s)?Path.GetFullPath(s):"";
   }catch{return "";}
  }
  static string Locate(string exe,params string[] paths){
   foreach(var p in paths)if(File.Exists(p))return p;
   foreach(var root in RegistryRoots())
    try{using(var k=root.OpenSubKey(@"Software\Microsoft\Windows\CurrentVersion\App Paths\"+exe)){
     if(k!=null){string found=Executable(k.GetValue("") as string);if(found!="")return found;}
    }}catch{}
   foreach(var p in Process.GetProcessesByName(Path.GetFileNameWithoutExtension(exe)))using(p){try{var path=ProcessPath(p.Id);if(Executable(path)!="")return path;}catch{}}
   return "";
  }
  public static List<ProgramRule> Presets(){
   var list=new List<ProgramRule>();
   foreach(var pair in new[]{new[]{"chrome","Google Chrome","chrome.exe",@"Google\Chrome\Application\chrome.exe"},new[]{"cursor","Cursor","Cursor.exe",@"cursor\Cursor.exe"},new[]{"antigravity","Antigravity","Antigravity.exe",@"antigravity\Antigravity.exe"}}){
    string path=Locate(pair[2],Path.Combine(Local,pair[0]=="chrome"?"":"Programs",pair[3]),Path.Combine(Folder(Environment.SpecialFolder.ProgramFiles),pair[3]),Path.Combine(Folder(Environment.SpecialFolder.ProgramFilesX86),pair[3]));
    if(path==""&&pair[0]!="chrome")continue;
    list.Add(new ProgramRule{Id=pair[0],Name=pair[1],Preset=pair[0],Path=path,Children=path==""||SafeFolder(path),Mode=pair[0]=="chrome"?"smart":"full"});
   }
   return list;
  }
  public static bool Blocked(string s){
   return Regex.IsMatch(Path.GetFileName(s),@"(?i)^(?:verge-mihomo|mihomo(?:-.*)?|clash(?:-.*)?|pureip|纯净ip配置器|AntigravityRouteSync|unins\d*|uninstall.*|system|svchost|lsass|winlogon|csrss|smss|services|wininit|dwm|registry|fontdrvhost|msmpeng|sihost|conhost|dllhost|rundll32|backgroundtaskhost|searchprotocolhost)\.exe$");
  }
  delegate bool WindowVisitor(IntPtr hwnd,IntPtr state);
  [DllImport("user32.dll")]static extern bool EnumWindows(WindowVisitor visitor, IntPtr state);
  [DllImport("user32.dll")]static extern bool IsWindowVisible(IntPtr hwnd);
  [DllImport("user32.dll")]static extern int GetWindowThreadProcessId(IntPtr hwnd,out int pid);
  [DllImport("user32.dll",CharSet=CharSet.Unicode)]static extern int GetWindowTextLength(IntPtr hwnd);
  public static HashSet<string> WindowApps(){
   var pids=new HashSet<int>();
   EnumWindows((w,s)=>{
    if(IsWindowVisible(w)&&GetWindowTextLength(w)>0){int pid;GetWindowThreadProcessId(w,out pid);pids.Add(pid);}
    return true;
   },IntPtr.Zero);
   return new HashSet<string>(pids.Select(ProcessPath).Where(p=>p!=""),StringComparer.OrdinalIgnoreCase);
  }
  static readonly Dictionary<string,string> DisplayNames=new Dictionary<string,string>(StringComparer.OrdinalIgnoreCase){
   {"code.exe","Visual Studio Code"},{"msedge.exe","Microsoft Edge"},{"firefox.exe","Firefox"},
   {"Weixin.exe","微信"},{"WeChat.exe","微信"},{"TIM.exe","TIM"},{"explorer.exe","文件资源管理器"},
   {"notepad.exe","记事本"},{"mspaint.exe","画图"},{"taskmgr.exe","任务管理器"},
   {"mstsc.exe","远程桌面连接"},{"powershell.exe","Windows PowerShell"},{"pwsh.exe","PowerShell"},
   {"winword.exe","Microsoft Word"},{"excel.exe","Microsoft Excel"},{"powerpnt.exe","Microsoft PowerPoint"},
   {"cmd.exe","命令提示符"},{"chrome.exe","Google Chrome"},{"outlook.exe","Microsoft Outlook"}
  };
  public static bool Prominent(ProgramRule a){return DisplayNames.ContainsKey(Path.GetFileName(a.Path));}
  public static HashSet<string> RunningPaths(){
   var result=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   foreach(var p in Process.GetProcesses())using(p){
    try{var path=ProcessPath(p.Id);if(path!="")result.Add(path);}catch{}
   }
   return result;
  }
  public static List<ProgramRule> Scan(){return Scan(RunningPaths());}
  public static List<ProgramRule> Scan(IEnumerable<string> paths){
   var list=Presets();
   string thisApp=ProcessPath(Process.GetCurrentProcess().Id);
   var seen=new HashSet<string>(list.Select(a=>a.Path),StringComparer.OrdinalIgnoreCase);
   Action<string,string> add=(path,name)=>{
    try{
     path=Executable(path);
     if(path==""||Util.Same(path,thisApp)||Blocked(path)||!seen.Add(path))return;
     string display;
     if(DisplayNames.TryGetValue(Path.GetFileName(path),out display))name=display;
     if(String.IsNullOrWhiteSpace(name))name=Path.GetFileNameWithoutExtension(path);
     bool sys=Util.Under(path,Util.Sys(""))||path.IndexOf("\\WindowsApps\\",StringComparison.OrdinalIgnoreCase)>=0;
     list.Add(new ProgramRule{Path=path,Name=name.Trim(),SystemApp=sys,Mode="off"});
    }catch{}
   };
   foreach(var root in RegistryRoots()){
    const string prefix=@"Software\Microsoft\Windows\CurrentVersion\";
     foreach(var part in new[]{"App Paths","Uninstall"}){
      try{using(var key=root.OpenSubKey(prefix+part)){
       if(key==null)continue;
       foreach(string sub in key.GetSubKeyNames()){
        try{using(var k=key.OpenSubKey(sub)){
         if(k==null)continue;
         if(part=="App Paths")add(k.GetValue("") as string,null);
         else add(k.GetValue("DisplayIcon") as string,k.GetValue("DisplayName") as string);
        }}catch{}
       }
      }}catch{}
     }
   }
   foreach(var path in paths)add(path,null);
   foreach(var s in new[]{"notepad","mspaint","cmd","mstsc","curl","ftp","ssh","taskmgr","mmc","regedit",@"WindowsPowerShell\v1.0\powershell",@"OpenSSH\ssh"})add(Util.Sys(@"System32\"+s+".exe"),null);
   foreach(var s in new[]{@"Microsoft\Edge\Application\msedge.exe",@"Mozilla Firefox\firefox.exe",@"Google\Chrome\Application\chrome.exe",@"Microsoft VS Code\Code.exe",@"Git\cmd\git.exe"}){
    foreach(var dir in new[]{Folder(Environment.SpecialFolder.ProgramFiles),Folder(Environment.SpecialFolder.ProgramFilesX86),Path.Combine(Local,"Programs")})add(Path.Combine(dir,s),null);
   }
   foreach(var x in list.Where(a=>a.Preset!=""))x.Mode="off";
   return list.OrderByDescending(a=>a.Preset!="").ThenBy(a=>a.SystemApp).ThenBy(a=>a.Name,StringComparer.CurrentCultureIgnoreCase).ToList();
  }
  [DllImport("iphlpapi.dll")]
  static extern uint GetExtendedTcpTable([Out] byte[] data,ref int size,bool order,int family,int tableClass,uint reserved);
  public static int ListenerPid(int port,bool onlyLoopback=false){
   // AF_INET, TCP_TABLE_OWNER_PID_LISTENER; read the bound IPv4 address
   // and port, never guess ownership from just a process name.
   int size=0;byte[] data=null;var owners=new HashSet<int>();
   for(int i=0;i<4;i++){
    var status=GetExtendedTcpTable(data,ref size,false,2,3,0);
    if(status==122&&size>0&&size<16777216){data=new byte[size];continue;}
    if(status!=0||data==null||data.Length<4)return 0;
    int count=BitConverter.ToInt32(data,0);
    if(count>(data.Length-4)/24)return 0;
    for(int row=0,k=4;row<count;row++,k+=24){
     int address=BitConverter.ToInt32(data,k+4);
     if(data[k+8]*256+data[k+9]!=port)continue;
     if(onlyLoopback&&address!=0x0100007F)return 0;
     if(address==0||address==0x0100007F)owners.Add(BitConverter.ToInt32(data,k+20));
    }
    break;
   }
   return owners.Count==1?owners.Single():0;
  }
  public static string ListenerOwner(int port){int pid=ListenerPid(port);return pid>0?ProcessPath(pid):"";}
  public static List<string> Adapters(string device){
   return NetworkInterface.GetAllNetworkInterfaces().Where(n=>n.OperationalStatus==OperationalStatus.Up&&n.NetworkInterfaceType!=NetworkInterfaceType.Loopback&&!Util.Same(n.Name,device)&&!Regex.IsMatch(n.Name+" "+n.Description,@"(?i)\b(meta|mihomo|clash|loopback|filter|scheduler)\b|内核调试")&&(n.NetworkInterfaceType==NetworkInterfaceType.Ppp||n.NetworkInterfaceType==NetworkInterfaceType.Tunnel||(int)n.NetworkInterfaceType==53||Regex.IsMatch(n.Name+" "+n.Description,@"(?i)vpn|wireguard|wintun|zerotier|tailscale|anyconnect|fortinet|nordlynx|tap-windows|tunnel|虚拟专用"))&&n.GetIPProperties().UnicastAddresses.Count>0)
     .Select(n=>n.Name).Distinct().ToList();
  }
  public static string Test(LocalRoute l,Engine e,bool speak){
   if(l.Kind=="direct"){
    Util.Require(Adapters(e.Device).Contains(l.Adapter),"所选网卡未连接。请先启动本地 VPN，再刷新网卡列表。");
    return "网卡已连接";
   }
   Util.Require(l.Port>0&&l.Port<=65535&&!e.Ports.Contains(l.Port),"端口无效或与 Clash 自身端口冲突，可能造成代理回环。");
   Util.Require(l.Kind=="http"||l.Kind=="socks5","不支持的本机代理协议。");
   var owner=ListenerOwner(l.Port);
   if(owner!="")Util.Require(!Blocked(owner),"该端口由 Clash 或其他系统组件占用，请选择独立 VPN 的本机端口。");
   if(!speak){
    Util.Require(IPGlobalProperties.GetIPGlobalProperties().GetActiveTcpListeners().Any(a=>a.Port==l.Port&&(a.Address.Equals(IPAddress.Loopback)||a.Address.Equals(IPAddress.Any))),"本机端口 "+l.Port+" 尚未监听，请先启动对应 VPN 的代理服务。");
    return "端口正在监听";
   }
   try{
    using(var c=new TcpClient(AddressFamily.InterNetwork)){
     c.ReceiveTimeout=1800;c.SendTimeout=1800;
     var ar=c.BeginConnect(IPAddress.Loopback,l.Port,null,null);
     using(var h=ar.AsyncWaitHandle){if(!h.WaitOne(1500))throw new TimeoutException();}
     c.EndConnect(ar);
     using(var s=c.GetStream()){
      byte[] msg=l.Kind=="socks5"?new byte[]{5,1,0}:Encoding.ASCII.GetBytes("OPTIONS * HTTP/1.1\r\nHost: localhost\r\nConnection: close\r\n\r\n");
      s.Write(msg,0,msg.Length);
      if(l.Kind=="socks5"){Util.Require(s.ReadByte()==5&&s.ReadByte()==0,"端口未接受免认证 SOCKS5。");return "SOCKS5 握手成功";}
      byte[] pre=new byte[12];for(int i=0;i<12;i++){var ch=s.ReadByte();if(ch<0)break;pre[i]=(byte)ch;}
      var status=Encoding.ASCII.GetString(pre);Util.Require(status.StartsWith("HTTP/")&&!status.EndsWith("407"),"没有收到可用的 HTTP 回应。");return "HTTP 端口已响应，未测试外网";
     }
    }
   }catch(InvalidOperationException){throw;}catch{throw new InvalidOperationException("无法连接本机端口，请确认代理软件已启动且协议、端口匹配。");}
  }
 }
}

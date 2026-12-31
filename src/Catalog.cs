using System;
using System.Collections.Generic;
using Microsoft.Win32;
using System.IO;
using System.Linq;
using System.Diagnostics;
using System.Text.RegularExpressions;
using System.Runtime.InteropServices;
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
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode,SetLastError=true)]
  static extern uint GetFinalPathNameByHandle(Microsoft.Win32.SafeHandles.SafeFileHandle file,StringBuilder text,uint length,uint flags);
  // Use the same resolved Win32 path that the listener and process snapshots
  // report, even when a file was selected through a directory junction.
  internal static string LaunchPath(string path){
   const string invalid="请指定本机固定磁盘上的 EXE 文件。";
   Util.Require(!String.IsNullOrWhiteSpace(path)&&Regex.IsMatch(path,@"^[a-zA-Z]:\\")&&Util.Same(Path.GetExtension(path),".exe")&&
    new DriveInfo(path.Substring(0,1)).DriveType==DriveType.Fixed,invalid);
   var output=new StringBuilder(32768);
   using(var file=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.ReadWrite|FileShare.Delete)){
    uint n=GetFinalPathNameByHandle(file.SafeFileHandle,output,(uint)output.Capacity,0);
    Util.Require(n>4&&n<output.Capacity&&output.ToString(0,4)==@"\\?\",invalid);
   }
   var resolved=output.ToString().Substring(4);
   Util.Require(Regex.IsMatch(resolved,@"^[a-zA-Z]:\\")&&new DriveInfo(resolved.Substring(0,1)).DriveType==DriveType.Fixed&&
    Util.Same(Path.GetExtension(resolved),".exe")&&resolved.IndexOf(':',2)<0,invalid);
   return resolved;
  }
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
  internal sealed class Listener {
   internal int Port,Pid,Address;
   internal bool IPv6;
   internal long Created;
   internal bool Local{get{return Address==0||Address==0x0100007F;}}
  }
  internal static int LoopbackClient(int clientPort,int serverPort){
   // The client half of one established connection, not its listening server.
   int size=0;byte[] data=null;
   for(int i=0;i<4;i++){
    uint status=GetExtendedTcpTable(data,ref size,false,2,4,0);
    if(status==122&&size>0&&size<16777216){data=new byte[size];continue;}
    if(status!=0||data==null||data.Length<4)return 0;
    int count=BitConverter.ToInt32(data,0);
    if(count<0||count>(data.Length-4)/24)return 0;
    for(int n=0,k=4;n<count;n++,k+=24){
     if(data[k+8]*256+data[k+9]!=clientPort||data[k+16]*256+data[k+17]!=serverPort)continue;
     if(BitConverter.ToInt32(data,k)==5&&BitConverter.ToInt32(data,k+4)==0x0100007F&&BitConverter.ToInt32(data,k+12)==0x0100007F)
      return BitConverter.ToInt32(data,k+20);
    }
    break;
   }
   return 0;
  }
  internal static List<Listener> TcpListeners(bool ipv6=false,bool timestamps=false){
   // OWNER_MODULE_LISTENER carries a FILETIME for the lifetime of this
   // listener. The two tables use 8- and 4-byte alignment respectively.
   int size=0;byte[] data=null;var result=new List<Listener>();
   for(int i=0;i<4;i++){
    var status=GetExtendedTcpTable(data,ref size,false,ipv6?23:2,timestamps?6:3,0);
    if(status==122&&size>0&&size<16777216){data=new byte[size];continue;}
    if(status!=0||data==null||data.Length<4)return result;
    int count=BitConverter.ToInt32(data,0);
    int fields=ipv6?56:24,offset=timestamps?8:4,stride=fields+(timestamps?136:0);
    if(count<0||count>(data.Length-offset)/stride)return result;
    for(int row=0,k=offset;row<count;row++,k+=stride){
     int off=k+(ipv6?20:8);
     int address=BitConverter.ToInt32(data,k+4);
     if(ipv6){
      bool local=true;for(int b=0;b<15;b++)if(data[k+b]!=0){local=false;break;}
      address=!local?-1:data[k+15]==0?0:data[k+15]==1?0x0100007F:-1;
     }
     result.Add(new Listener{Address=address,IPv6=ipv6,Port=data[off]*256+data[off+1],Pid=BitConverter.ToInt32(data,k+fields-4),Created=timestamps?BitConverter.ToInt64(data,k+fields):0});
    }
    break;
   }
   return result;
  }
  public static int ListenerPid(int port,bool onlyLoopback=false,bool ipv6=false){
   var matches=TcpListeners(ipv6).Where(x=>x.Port==port).ToList();
   if(onlyLoopback&&matches.Any(x=>x.Address!=0x0100007F))return 0;
   var owners=matches.Where(x=>x.Local).Select(x=>x.Pid).Distinct().ToArray();
   return owners.Length==1?owners[0]:0;
  }
  public static string ListenerOwner(int port,bool ipv6=false){int pid=ListenerPid(port,false,ipv6);return pid>0?ProcessPath(pid):"";}
  // Some VPNs run as a Windows service whose image path is not readable.
  // Accept only a recognized VPN name AND the same PID and creation time.
  // A client restart requires a fresh selection, even if it reuses the port.
  internal static VpnSource ServiceListener(Listener item,string name,Engine engine){
   if(item==null||item.Created<=0||!item.Local||!AllowedProvider(name,engine,item.Pid)||VpnDiscovery.Client(name)=="")return null;
   var id=name+"|"+item.Pid+"|"+item.Created+"|"+item.Port+"|"+item.IPv6;
   return new VpnSource{Port=item.Port,IPv6=item.IPv6,Owner=name,Title=Path.GetFileNameWithoutExtension(name),Pid=item.Pid,
    Suggested=true,Wildcard=item.Address==0,Source="服务进程 · 重启后需重选",Binding=VpnDiscovery.Identity("listener",id)};
  }
  internal static bool AllowedProvider(string path,Engine e,int pid){
   if(pid<=4||pid==e.ServerPid||String.IsNullOrEmpty(path))return false;
   if(Regex.IsMatch(Path.GetFileName(path),@"(?i)^clash-verge(?:-service)?\.exe$"))return false;
   // A second, independent Mihomo can be a provider, never the controller
   // receiving this subscription. Match the actual port owner, not its brand.
   return !Blocked(path)||Regex.IsMatch(Path.GetFileName(path),@"(?i)^(?:verge-mihomo|mihomo(?:-.*)?|clash(?:-.*)?)\.exe$");
  }
  internal static VpnSource VerifyLocal(LocalRoute l,Engine e){
   if(l.Kind=="direct"){
    var adapter=VpnDiscovery.Adapters(e.Device).FirstOrDefault(x=>x.Matches(l));
    Util.Require(adapter!=null,"网卡已断开或标识已变化。请连接 VPN，再到「本机 VPN」重新选择。");
    return adapter;
   }
   Util.Require(l.Kind=="http"||l.Kind=="socks5","不支持的本机代理协议。");
   Util.Require(l.Port>0&&l.Port<=65535&&!e.Ports.Contains(l.Port)&&e.Port!=l.Port&&e.HttpPort!=l.Port,"端口无效或与当前内核端口冲突。");
   var pid=ListenerPid(l.Port,false,l.IPv6);string path=pid==0?"":ProcessPath(pid);
   if(pid>4&&(path==""||!String.IsNullOrEmpty(l.Binding)&&l.Binding!=VpnDiscovery.Identity("exe",path))){
    var listener=TcpListeners(l.IPv6,true).Where(x=>x.Local&&x.Port==l.Port).ToArray();
    if(listener.Length==1&&listener[0].Pid==pid){
     var service=ServiceListener(listener[0],ProcessTree.Name(pid),e);
     if(service!=null&&service.Matches(l)&&pid==ListenerPid(l.Port,false,l.IPv6))return service;
    }
   }
   Util.Require(AllowedProvider(path,e,pid),"未找到可用的本机监听进程。请检查客户端是否开启，且端口不属于当前内核。");
   var live=new VpnSource{Port=l.Port,IPv6=l.IPv6,Pid=pid,Owner=Path.GetFileName(path),Title=Path.GetFileNameWithoutExtension(path),Binding=VpnDiscovery.Identity("exe",path)};
   Util.Require(live.Matches(l),"端口已由其他程序监听。请到「本机 VPN」核对后重新选择。");
   return live;
  }
  public static string Test(LocalRoute l,Engine e,bool speak){
   var live=VerifyLocal(l,e);
   if(l.Kind=="direct")return "网卡已连接  ·  "+live.Routes;
   if(!speak)return "已核对本机监听进程";
   LocalProxy.Check(l,live.Pid);
   return l.Kind=="http"?"HTTP CONNECT 回环验证通过":"SOCKS5 免认证握手通过";
  }
 }
}

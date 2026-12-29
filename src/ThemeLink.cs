using System;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace PureIP {
 // No shell association changes. The user explicitly creates this shortcut.
 // Only replace an intact file previously written for this exact executable.
 internal static class ThemeLink {
  const string FileName="纯净ip配置器 · CX.lnk";
  static string Mark{get{return Path.Combine(Util.Root,"desktop-link.txt");}}
  internal static string Desktop{get{return Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);}}
  static string Fingerprint(string file){
   using(var h=SHA256.Create())using(var stream=File.OpenRead(file)){
    return Util.Hash(Assembly.GetExecutingAssembly().Location)+"|"+BitConverter.ToString(h.ComputeHash(stream));
   }
  }
  internal static bool Owned(string desktop){
   try{
    if(!File.Exists(Mark)||String.IsNullOrEmpty(desktop))return false;
    var file=new FileInfo(Path.Combine(desktop,FileName));
    return file.Exists&&file.Length<1048576&&(file.Attributes&FileAttributes.ReparsePoint)==0&&
     File.ReadAllText(Mark)==Fingerprint(file.FullName);
   }catch{return false;}
  }
  static void Set(object link,string name,string value){
   link.GetType().InvokeMember(name,BindingFlags.SetProperty,null,link,new object[]{value});
  }
  internal static void Create(string desktop,int theme){
   Util.Require(!String.IsNullOrEmpty(desktop)&&Directory.Exists(desktop),"未找到桌面文件夹。");
   string dest=Path.Combine(desktop,FileName),exe=Assembly.GetExecutingAssembly().Location;
   bool replacing=File.Exists(dest);
   const string collision="桌面有同名或已修改的快捷方式，已保留原文件。";
   Util.Require(!replacing||Owned(desktop),collision);
   string folder=Path.Combine(Util.Root,"Icons");
   Directory.CreateDirectory(folder);
   Util.Require((File.GetAttributes(folder)&FileAttributes.ReparsePoint)==0,"无法使用链接目录保存主题图标。");
   string icon=Path.Combine(folder,"CX-"+theme+".ico");
   var data=Brand.Ico(theme);
   if(!File.Exists(icon)){
    using(var f=new FileStream(icon,FileMode.CreateNew,FileAccess.Write,FileShare.None))f.Write(data,0,data.Length);
   }else{
    var info=new FileInfo(icon);
    Util.Require((info.Attributes&FileAttributes.ReparsePoint)==0&&info.Length==data.Length&&File.ReadAllBytes(icon).SequenceEqual(data),"现有图标文件已被修改，已停止更新快捷方式。");
   }
   var temp=Path.Combine(desktop,"CX-"+Guid.NewGuid().ToString("N")+".lnk");
   object shell=null,link=null;
   try{
    var type=Type.GetTypeFromProgID("WScript.Shell");
    Util.Require(type!=null,"本机没有可用的 Windows 快捷方式组件。");
    shell=Activator.CreateInstance(type);
    link=type.InvokeMember("CreateShortcut",BindingFlags.InvokeMethod,null,shell,new object[]{temp});
    Set(link,"TargetPath",exe);Set(link,"WorkingDirectory",Path.GetDirectoryName(exe));
    Set(link,"Description","纯净ip配置器 · CX");Set(link,"IconLocation",icon+",0");
    link.GetType().InvokeMember("Save",BindingFlags.InvokeMethod,null,link,null);
    string stamp=Fingerprint(temp);
    if(replacing){Util.Require(Owned(desktop),collision);File.Replace(temp,dest,null);}
    else File.Move(temp,dest);
    Util.Atomic(Mark,stamp);
    SHChangeNotify(replacing?0x2000:2,5,dest,IntPtr.Zero);
   }finally{
    if(link!=null)Marshal.FinalReleaseComObject(link);
    if(shell!=null)Marshal.FinalReleaseComObject(shell);
    if(File.Exists(temp))File.Delete(temp);
   }
  }
  [DllImport("shell32.dll",CharSet=CharSet.Unicode)]static extern void SHChangeNotify(int evt,uint flags,string file,IntPtr extra);
 }
}

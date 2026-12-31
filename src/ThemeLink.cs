using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

namespace PureIP {
 // A shortcut must match our recorded file AND this installation. A correct
 // fingerprint alone says nothing about the icon Explorer is currently using.
 internal static class ThemeLink {
  internal enum Status { Missing,Foreign,Pending,Current,Unavailable }
  const string FileName="纯净ip配置器 · CX.lnk";
  const string Collision="有同名快捷方式属于其他安装或已被修改，已保留原文件。";
  static readonly Dictionary<int,byte[]> icons=new Dictionary<int,byte[]>();
  static string Mark{get{return Path.Combine(Util.Root,"desktop-link.txt");}}
  static string Exe{get{return Assembly.GetExecutingAssembly().Location;}}
  static string Folder{get{return Path.Combine(Util.Root,"Icons");}}
  internal static string Desktop{get{return Environment.GetFolderPath(Environment.SpecialFolder.DesktopDirectory);}}
  static byte[] Image(int theme){
   byte[] bytes;if(!icons.TryGetValue(theme,out bytes))icons[theme]=bytes=Brand.Ico(theme);
   return bytes;
  }
  static string Fingerprint(string file){
   using(var h=SHA256.Create())using(var stream=File.OpenRead(file)){
    return Util.Hash(Exe)+"|"+BitConverter.ToString(h.ComputeHash(stream));
   }
  }
  internal static bool Owned(string desktop){
   try{
    if(!File.Exists(Mark)||String.IsNullOrEmpty(desktop))return false;
    var file=new FileInfo(Path.Combine(desktop,FileName));
    return file.Exists&&file.Length<1048576&&(file.Attributes&FileAttributes.ReparsePoint)==0&&
     new FileInfo(Mark).Length<1024&&File.ReadAllLines(Mark).Contains(Fingerprint(file.FullName));
   }catch{return false;}
  }
  static void WithLink(string path,Action<object> action){
   object shell=null,link=null;
   try{
    var type=Type.GetTypeFromProgID("WScript.Shell");
    Util.Require(type!=null,"本机没有可用的 Windows 快捷方式组件。");
    shell=Activator.CreateInstance(type);
    link=type.InvokeMember("CreateShortcut",BindingFlags.InvokeMethod,null,shell,new object[]{path});
    action(link);
   }finally{
    if(link!=null)Marshal.FinalReleaseComObject(link);
    if(shell!=null)Marshal.FinalReleaseComObject(shell);
   }
  }
  static void Set(object link,string name,string value){
   link.GetType().InvokeMember(name,BindingFlags.SetProperty,null,link,new object[]{value});
  }
  static string Get(object link,string name){
   return Convert.ToString(link.GetType().InvokeMember(name,BindingFlags.GetProperty,null,link,null));
  }
  internal static string ReadIcon(string file){
   string icon="";
   WithLink(file,link=>{
    Util.Require(Util.Same(Get(link,"TargetPath"),Exe)&&Get(link,"Arguments")=="",Collision);
    string value=Get(link,"IconLocation");
    int comma=value.LastIndexOf(',');
    if(comma>0&&value.Substring(comma+1).Trim()=="0")icon=value.Substring(0,comma).Trim().Trim('"');
   });
   return icon;
  }
  static bool SameIcon(string file,byte[] data){
   if(!Util.Same(Path.GetDirectoryName(file),Folder)||!Directory.Exists(Folder)||(File.GetAttributes(Folder)&FileAttributes.ReparsePoint)!=0)return false;
   var info=new FileInfo(file);
   return info.Exists&&(info.Attributes&FileAttributes.ReparsePoint)==0&&info.Length==data.Length&&File.ReadAllBytes(file).SequenceEqual(data);
  }
  internal static Status Inspect(string desktop,int theme){
   try{
    if(String.IsNullOrEmpty(desktop)||!Directory.Exists(desktop))return Status.Unavailable;
    string path=Path.Combine(desktop,FileName);
    if(!File.Exists(path))return Status.Missing;
    if(!Owned(desktop))return Status.Foreign;
    var file=ReadIcon(path);
    return file!=""&&SameIcon(file,Image(theme))?Status.Current:Status.Pending;
   }catch{return Status.Unavailable;}
  }
  static string IconFile(int theme,string skip){
   Directory.CreateDirectory(Folder);
   Util.Require((File.GetAttributes(Folder)&FileAttributes.ReparsePoint)==0,"无法使用链接目录保存主题图标。");
   var data=Image(theme);
   string suffix;
   using(var h=SHA256.Create())suffix=BitConverter.ToString(h.ComputeHash(data),0,6).Replace("-","");
   // Use a fresh path after artwork changes, and alternate paths on a manual
   // refresh. Do not flush the machine-wide icon cache or overwrite edited ICOs.
   for(int i=0;i<4;i++){
    string path=Path.Combine(Folder,"CX-"+theme+"-"+suffix+(i==0?"":"-"+i)+".ico");
    if(Util.Same(path,skip))continue;
    if(!File.Exists(path)){
     using(var f=new FileStream(path,FileMode.CreateNew,FileAccess.Write,FileShare.None)){f.Write(data,0,data.Length);f.Flush(true);}
    }
    if(SameIcon(path,data))return path;
   }
   throw new InvalidOperationException("主题图标文件已被修改，未覆盖原图标。");
  }
  internal static void Create(string desktop,int theme,bool refresh=false){
   Util.Require(!String.IsNullOrEmpty(desktop)&&Directory.Exists(desktop),"未找到桌面文件夹。");
   string dest=Path.Combine(desktop,FileName);
   bool replacing=File.Exists(dest);
   Util.Require(!replacing||Owned(desktop),Collision);
   string prior=replacing?Fingerprint(dest):"";
   string oldIcon=replacing?ReadIcon(dest):"";
   string icon=IconFile(theme,refresh?oldIcon:"");
   var temp=Path.Combine(desktop,"CX-"+Guid.NewGuid().ToString("N")+".lnk");
   try{
    WithLink(temp,link=>{
     Set(link,"TargetPath",Exe);Set(link,"WorkingDirectory",Path.GetDirectoryName(Exe));
     Set(link,"Description","纯净ip配置器 · CX");Set(link,"IconLocation",icon+",0");
     link.GetType().InvokeMember("Save",BindingFlags.InvokeMethod,null,link,null);
    });
    Util.Require(Util.Same(ReadIcon(temp),icon),"Windows 未保存正确的图标路径，已保留原快捷方式。");
    string stamp=Fingerprint(temp);
    // Stage the two exact allowed fingerprints before publishing the .lnk.
    // A failed mark write cannot orphan the user's existing shortcut.
    Util.Atomic(Mark,replacing?prior+"\n"+stamp:stamp);
    if(replacing){
     Util.Require(Owned(desktop)&&Fingerprint(dest)==prior,Collision);
     File.Replace(temp,dest,null);
    }else File.Move(temp,dest);
    if(replacing)try{Util.Atomic(Mark,stamp);}catch(IOException){}catch(UnauthorizedAccessException){}
    const uint pathAndFlushNowait=0x0005|0x2000;
    SHChangeNotify(replacing?0x2000:2,pathAndFlushNowait,dest,IntPtr.Zero);
    SHChangeNotify(0x1000,pathAndFlushNowait,desktop,IntPtr.Zero);
    Util.Require(Inspect(desktop,theme)==Status.Current,"快捷方式已写入，但无法核实图标。请在设置中重试。");
   }finally{if(File.Exists(temp))File.Delete(temp);}
  }
  internal static string AppShortcut(string desktop,IndependentApp app){
   app.Validate();
   Util.Require(!String.IsNullOrEmpty(desktop)&&Directory.Exists(desktop),"未找到桌面文件夹。");
   string name=String.Concat(app.Name.Select(c=>Path.GetInvalidFileNameChars().Contains(c)?'_':c)).Trim().TrimEnd('.');
   Util.Require(name.Length>0,"请先填写有效的应用名称。");
   var dest=Path.Combine(desktop,name+" · CX 分流.lnk");
   Util.Require(!File.Exists(dest),"桌面上已有同名快捷方式，已保留原文件。");
   var temp=Path.Combine(desktop,"CX-"+Guid.NewGuid().ToString("N")+".lnk");
   string arguments="--launch --local-app "+app.Id;
   try{
    WithLink(temp,link=>{
     Set(link,"TargetPath",Exe);Set(link,"WorkingDirectory",Path.GetDirectoryName(Exe));
     Set(link,"Arguments",arguments);Set(link,"IconLocation",app.Path+",0");
     Set(link,"Description","通过 CX 独立分流启动 "+app.Name);
     link.GetType().InvokeMember("Save",BindingFlags.InvokeMethod,null,link,null);
    });
    WithLink(temp,link=>Util.Require(Util.Same(Get(link,"TargetPath"),Exe)&&Get(link,"Arguments")==arguments,
     "Windows 未正确保存分流参数，已取消创建。"));
    File.Move(temp,dest);
    SHChangeNotify(2,0x0005|0x2000,dest,IntPtr.Zero);
    return dest;
   }finally{if(File.Exists(temp))File.Delete(temp);}
  }
  [DllImport("shell32.dll",CharSet=CharSet.Unicode)]static extern void SHChangeNotify(int evt,uint flags,string file,IntPtr extra);
 }
}

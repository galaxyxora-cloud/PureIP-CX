using System;
using System.Diagnostics;
using System.IO;
using System.IO.Compression;
using System.Linq;
using System.Security.Cryptography;

namespace PureIP {
 internal static class RouterComponent {
  internal const string Version="1.14.12";
  internal const string FolderName="sing-box-"+Version+"-windows-amd64";
  internal const string Download="https://github.com/SagerNet/sing-box/releases/download/v"+Version+"/"+FolderName+".zip";
  internal const string Digest="A6537F3611A5B3859569D4669CC25668D6989D90B2345782E8B94754A7FD168C";
  const string ArchiveDigest="9AC21F14AA2B5E7C9F93109959403FCDBCE16932AF774E134C34F0EE0DA89A47";
  const string Invalid="组件与官方 sing-box "+Version+" Windows x64 版不一致，请重新导入。";
  internal static string Folder{get{return Path.Combine(Util.Root,"components",FolderName);}}
  internal static string Binary{get{return Path.Combine(Folder,"sing-box.exe");}}
  static void RequirePlain(string path){
   Util.Require((File.GetAttributes(path)&FileAttributes.ReparsePoint)==0,"组件目录或文件是链接，已停止。");
  }
  static void Prepare(bool create){
   Util.Require(Environment.Is64BitOperatingSystem,"仅支持 64 位 Windows 的进程接管。");
   foreach(string path in new[]{Util.Root,Path.GetDirectoryName(Folder),Folder}){
    if(create)Directory.CreateDirectory(path);
    RequirePlain(path);
   }
   Util.Require(!Directory.EnumerateFileSystemEntries(Folder).Any(f=>!Util.Same(f,Binary)),"组件目录含有其他文件，请将其移出后再试。");
  }
  static void Verify(Stream data,long length,string hash){
   Util.Require(data.Length==length,Invalid);
   using(var sha=SHA256.Create())Util.Require(BitConverter.ToString(sha.ComputeHash(data)).Replace("-","")==hash,Invalid);
   data.Position=0;
  }
  internal static FileStream Lock(){
   Prepare(false);RequirePlain(Binary);
   Util.Require(Util.Same(Catalog.LaunchPath(Binary),Binary),"无法确定接管组件的位置。");
   var data=new FileStream(Binary,FileMode.Open,FileAccess.Read,FileShare.Read);
   try{Verify(data,73867776,Digest);return data;}catch{data.Dispose();throw;}
  }
  static void Copy(Stream data){
   Prepare(true);
   if(File.Exists(Binary)){using(Lock()){}return;}
   string temp=Path.Combine(Folder,".new-"+Util.Id());
   try{
    using(var output=new FileStream(temp,FileMode.CreateNew,FileAccess.ReadWrite,FileShare.None)){
     data.CopyTo(output);output.Flush(true);output.Position=0;
     Verify(output,73867776,Digest);
    }
    File.Move(temp,Binary);
   }finally{if(File.Exists(temp))File.Delete(temp);}
  }
  internal static void Import(string path){
   using(var source=new FileStream(path,FileMode.Open,FileAccess.Read,FileShare.Read)){
    if(Util.Same(Path.GetExtension(path),".zip")){
     Verify(source,31405525,ArchiveDigest);
     using(var archive=new ZipArchive(source,ZipArchiveMode.Read)){
      var entry=archive.GetEntry(FolderName+"/sing-box.exe");
      Util.Require(entry!=null&&entry.Length==73867776,Invalid);
      using(var stream=entry.Open())Copy(stream);
     }
    }else{
     Verify(source,73867776,Digest);Copy(source);
    }
   }
   using(Lock()){}
  }
  // The only elevated child is the exact pinned executable. No arbitrary
  // arguments, environment-based config, shell or writable config file.
  internal static Process Start(bool check,bool console){
   var start=new ProcessStartInfo(Binary,(check?"check":"run")+" --disable-color -c stdin"){
    UseShellExecute=false,WorkingDirectory=Folder,RedirectStandardInput=true,CreateNoWindow=!console
   };
   start.EnvironmentVariables.Clear();
   foreach(var name in new[]{"SystemRoot","WINDIR","TEMP","TMP","USERPROFILE","LOCALAPPDATA","PROGRAMDATA"}){
    var value=Environment.GetEnvironmentVariable(name);
    if(value!=null)start.EnvironmentVariables[name]=value;
   }
   start.EnvironmentVariables["PATH"]=Util.Sys("System32");
   return Process.Start(start);
  }
  internal static void Send(Process p,string config){
   using(var stream=p.StandardInput.BaseStream){
    var bytes=Util.U8.GetBytes(config);stream.Write(bytes,0,bytes.Length);
   }
  }
  internal static void Check(string config){
   using(var process=Start(true,false)){
    Send(process,config);
    if(!process.WaitForExit(12000)){process.Kill();throw new InvalidOperationException("接管配置校验超时。");}
    Util.Require(process.ExitCode==0,"内核未接受接管配置，未修改路由。");
   }
  }
 }
}

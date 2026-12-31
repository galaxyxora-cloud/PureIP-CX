using System;
using System.IO;
using System.Collections.Generic;
using System.Linq;
using System.Runtime.InteropServices;
using System.Text;

namespace PureIP {
 // A single on-demand Toolhelp snapshot. No WMI subscription, command line,
 // process injection, privileged handles or background worker.
 internal static class ProcessTree {
  [StructLayout(LayoutKind.Sequential,CharSet=CharSet.Unicode)]
  struct Entry {
   public uint Size,Usage;
   public int Pid;
   public UIntPtr Heap;
   public uint Module,Threads;
   public int Parent,BasePriority;
   public uint Flags;
   [MarshalAs(UnmanagedType.ByValTStr,SizeConst=260)]public string Name;
  }
  [DllImport("kernel32.dll",SetLastError=true)]static extern IntPtr CreateToolhelp32Snapshot(uint flags,uint id);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]static extern bool Process32FirstW(IntPtr h,ref Entry entry);
  [DllImport("kernel32.dll",CharSet=CharSet.Unicode)]static extern bool Process32NextW(IntPtr h,ref Entry entry);
  [DllImport("kernel32.dll")]static extern bool GetProcessTimes(IntPtr h,out long created,out long exit,out long kernel,out long user);
  [DllImport("kernel32.dll")]static extern bool GetExitCodeProcess(IntPtr h,out uint code);
  [DllImport("kernel32.dll")]static extern void GetSystemTimeAsFileTime(out long value);
  internal sealed class Item {
   public int Pid,Parent;
   public long Start;
   public string File;
  }
  static Item Read(Entry entry,long before){
   IntPtr process=Catalog.OpenProcess(0x1000,false,entry.Pid);
   if(process==IntPtr.Zero)return null;
   try{
    long born,exit,kernel,user;uint code;
    // GetProcessTimes leaves the exit timestamp undefined for live processes.
    if(!GetProcessTimes(process,out born,out exit,out kernel,out user)||born<=0||born>before||
       !GetExitCodeProcess(process,out code)||code!=259)return null;
    int size=2048;var path=new StringBuilder(size);
    if(!Catalog.QueryFullProcessImageName(process,0,path,ref size))return null;
    string file=path.ToString();
    if(!Util.Same(Path.GetFileName(file),entry.Name))return null;
    return new Item{Pid=entry.Pid,Parent=entry.Parent,Start=born,File=file};
   }finally{Catalog.CloseHandle(process);}
  }
  internal static bool UnderRoot(Item item,IDictionary<int,Item> items,Func<Item,bool> isRoot){
   var seen=new HashSet<int>{item.Pid};
   for(int depth=0;depth<64&&item.Parent>0;depth++){
    Item parent;
    if(!seen.Add(item.Parent)||!items.TryGetValue(item.Parent,out parent)||parent.Start>item.Start)return false;
    if(isRoot(parent))return true;
    item=parent;
   }
   return false;
  }
  static List<Entry> Snapshot(out long before){
   GetSystemTimeAsFileTime(out before);
   var shot=CreateToolhelp32Snapshot(2,0);
   Util.Require(shot!=new IntPtr(-1),"无法获取进程快照，请稍后重试。");
   var entries=new List<Entry>();
   try{
    var entry=new Entry{Size=(uint)Marshal.SizeOf(typeof(Entry))};
    Util.Require(Process32FirstW(shot,ref entry),"无法读取进程，请稍后重试。");
    do{entries.Add(entry);}while(Process32NextW(shot,ref entry));
   }finally{Catalog.CloseHandle(shot);}
   return entries;
  }
  internal static string Name(int pid){
   long before;
   return Snapshot(out before).FirstOrDefault(x=>x.Pid==pid).Name??"";
  }
  internal static Dictionary<int,string> Names(){
   long before;
   return Snapshot(out before).GroupBy(x=>x.Pid).Where(g=>g.Count()==1).ToDictionary(g=>g.Key,g=>g.Single().Name);
  }
  // Read only the ancestry of the process that opened this specific socket.
  // An unrelated process reusing a PID must not inherit a relay.
  internal static bool InFamily(int pid,int root,long created){
   if(pid<=4||root<=4||created<=0)return false;
   long before;var snapshot=Snapshot(out before).ToDictionary(x=>x.Pid);
   long newest=before;
   for(int i=0;i<64&&pid>4;i++){
    Entry row;if(!snapshot.TryGetValue(pid,out row))return false;
    var item=Read(row,newest);
    if(item==null||item.Start<created)return false;
    if(item.Pid==root)return item.Start==created;
    newest=item.Start;pid=item.Parent;
   }
   return false;
  }
  public static Dictionary<string,int> Inspect(ProgramRule app){
   var result=new Dictionary<string,int>(StringComparer.OrdinalIgnoreCase);
   if(String.IsNullOrEmpty(app.Path))return result;
   long before;var entries=Snapshot(out before);
   string main=Path.GetFileName(app.Path);
   var queue=new Queue<Entry>(entries.Where(e=>Util.Same(main,e.Name)));
   var children=entries.ToLookup(e=>e.Parent);
   var items=new Dictionary<int,Item>();
   var visited=new HashSet<int>();
   while(queue.Count!=0){
    var entry=queue.Dequeue();
    if(!visited.Add(entry.Pid))continue;
    var item=Read(entry,before);if(item==null)continue;
    items[entry.Pid]=item;
    foreach(var next in children[entry.Pid])queue.Enqueue(next);
   }
   foreach(Item item in items.Values){
    if(!UnderRoot(item,items,x=>Util.Same(app.Path,x.File)))continue;
    int count;result.TryGetValue(item.File,out count);result[item.File]=count+1;
   }
   return result;
  }
 }
}

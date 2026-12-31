using System;
using System.Collections.Generic;
using System.IO;
using System.Linq;
using System.Text.RegularExpressions;

namespace PureIP {
 // Favorites are local to this installation, independent of subscriptions.
 // No API token, subscription URL or raw executable path is stored.
 internal sealed class VpnBook {
  public int Version=1;
  public List<LocalRoute> Saved=new List<LocalRoute>();
  static string FileName{get{return Path.Combine(Util.Root,"vpn-favorites.json");}}
  internal static VpnBook Open(){
   if(!File.Exists(FileName))return new VpnBook();
   var fi=new FileInfo(FileName);
   Util.Require(fi.Length<=262144&&(fi.Attributes&FileAttributes.ReparsePoint)==0,"无法确认本机 VPN 收藏文件，请检查文件大小和位置。");
   VpnBook book=null;
   try{book=Util.Read<VpnBook>(File.ReadAllText(FileName,Util.U8));}catch{}
   Util.Require(book!=null&&book.Version==1&&book.Saved!=null&&book.Saved.Count<=64,"无法读取 VPN 收藏，已保留原文件。");
   var ids=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   var names=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
   foreach(var v in book.Saved){
    Validate(v);
    Util.Require(ids.Add(v.Id)&&names.Add(v.Name),"本机 VPN 收藏名称或 ID 重复。");
   }
   return book;
  }
  internal static void Validate(LocalRoute v){
   Util.Require(v!=null&&Regex.IsMatch(v.Id??"",@"\A[a-zA-Z0-9_]{1,40}\z")&&Regex.IsMatch(v.Binding??"",@"\A[A-F0-9]{64}\z"),"收藏缺少本机来源，请重新验证。");
   Util.Require(!String.IsNullOrWhiteSpace(v.Name)&&v.Name.Length<=64&&v.Name.Trim()==v.Name&&!Regex.IsMatch(v.Name,@"[\p{Cc}\p{Cf}]"),"请输入 1 到 64 字的名称。");
   if(v.Kind=="direct")Util.Require(!String.IsNullOrWhiteSpace(v.Adapter)&&v.Adapter.Length<=256,"收藏的网卡无效。");
   else LocalProxy.UriFor(v.Kind,v.Port);
  }
  internal static bool SameEndpoint(LocalRoute x,LocalRoute y){
   return x.Kind==y.Kind&&(x.Kind=="direct"?Util.Same(x.Adapter,y.Adapter):x.Port==y.Port&&x.IPv6==y.IPv6);
  }
  internal LocalRoute Find(string name){
   var entries=Saved.Where(x=>Util.Same(name,x.Name)||Util.Same(name,x.Id)).ToArray();
   Util.Require(entries.Length==1,"没有找到唯一的 VPN 收藏。请在「本机 VPN」中验证并收藏，或使用 --list-vpns 查看 ID。");
   return entries[0];
  }
  internal void Store(LocalRoute route){
   Validate(route);
   var current=Open();
   Util.Require(Util.J(current)==Util.J(this),"收藏已在别处更新，请刷新后重试。");
   var other=current.Saved.Where(x=>x.Id!=route.Id).ToList();
   Util.Require(other.Count<64,"最多可收藏 64 个本机出口。");
   Util.Require(!other.Any(x=>Util.Same(x.Name,route.Name)||Util.Same(x.Id,route.Name)||Util.Same(x.Name,route.Id)),"收藏名称已存在，请换个名称。");
   Util.Require(!other.Any(x=>SameEndpoint(x,route)&&x.Binding==route.Binding),"这个出口已收藏。");
   other.Insert(0,Util.Clone(route));current.Saved=other;
   Util.Atomic(FileName,Util.J(current));Saved=other;
  }
  internal void Remove(string id){
   var current=Open();
   Util.Require(Util.J(current)==Util.J(this)&&current.Saved.RemoveAll(x=>x.Id==id)==1,"收藏已变化，请刷新后重试。");
   Util.Atomic(FileName,Util.J(current));Saved=current.Saved;
  }
 }
}

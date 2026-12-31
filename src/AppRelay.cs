using System;
using System.Collections.Generic;
using System.Diagnostics;
using System.IO;
using System.Linq;
using System.Net;
using System.Net.Sockets;
using System.Text;
using System.Threading;
using System.Threading.Tasks;

namespace PureIP {
 // A short-lived, loopback-only HTTP proxy owned by one launched process.
 // Other applications cannot borrow its port. No TLS interception.
 internal sealed class AppRelay:IDisposable {
  readonly IndependentApp settings;
  readonly Dictionary<string,VerifiedPath> routes=new Dictionary<string,VerifiedPath>();
  readonly HashSet<TcpClient> sockets=new HashSet<TcpClient>();
  readonly TcpListener listener=new TcpListener(IPAddress.Loopback,0);
  volatile bool stopped;
  Timer monitor;
  int checking,revoked;
  int root;
  long started;
  internal int Port{get;private set;}
  internal AppRelay(IndependentApp app){
   settings=Util.Clone(app);
   try{
    foreach(var v in settings.Providers()){
     var route=new VerifiedPath(v,null,settings.Expected(v));
     routes.Add(VerifiedPath.Key(v),route);
     route.Prove();
    }
    Util.Require(routes.Count>0,"未指定可用的 VPN 出口。");
    listener.ExclusiveAddressUse=true;listener.Start(96);
    Port=((IPEndPoint)listener.LocalEndpoint).Port;
   }catch{Dispose();throw;}
  }
  internal void Start(Process child){
   root=child.Id;started=child.StartTime.ToUniversalTime().ToFileTimeUtc();
   monitor=new Timer(_=>Watch(),null,1200,1200);
   Listen();
  }
  internal void Recheck(){foreach(var link in routes.Values)link.Resolve(null,true);}
  void Watch(){
   if(stopped||Volatile.Read(ref revoked)!=0||Interlocked.Exchange(ref checking,1)!=0)return;
   try{
    lock(sockets)if(sockets.Count==0)return;
    foreach(var path in routes.Values)path.Check();
   }catch{Revoke();}
   finally{Volatile.Write(ref checking,0);}
  }
  void Revoke(){
   // Keep ownership of the port until the child exits. A stale environment
   // must not point at an unrelated listener after an upstream disappears.
   if(Interlocked.Exchange(ref revoked,1)!=0)return;
   TcpClient[] active;lock(sockets){active=sockets.ToArray();}
   foreach(var socket in active)Free(socket);
  }
  async void Listen(){
   while(!stopped){
    TcpClient client=null;
    try{
     client=await listener.AcceptTcpClientAsync().ConfigureAwait(false);
     if(!Register(client)){client.Close();continue;}
     Dispatch(client);continue;
    }catch{
     if(client!=null)client.Close();
    }
    if(!stopped)await Task.Delay(120).ConfigureAwait(false);
   }
  }
  bool Register(TcpClient client){
   lock(sockets){
    if(stopped||sockets.Count>=256)return false;
    sockets.Add(client);return true;
   }
  }
  void Free(TcpClient tcp){
   if(tcp==null)return;
   lock(sockets){sockets.Remove(tcp);}
   try{tcp.Close();}catch{}
  }
  static void Reply(Stream stream,string status){
   byte[] data=Encoding.ASCII.GetBytes("HTTP/1.1 "+status+"\r\nConnection: close\r\nContent-Length: 0\r\n\r\n");
   stream.Write(data,0,data.Length);
  }
  bool Owns(TcpClient incoming){
   var peer=(IPEndPoint)incoming.Client.RemoteEndPoint;
   if(!peer.Address.Equals(IPAddress.Loopback))return false;
   for(int n=0;n<3;n++){
    int pid=Catalog.LoopbackClient(peer.Port,Port);
    if(pid>0)return pid==root||ProcessTree.InFamily(pid,root,started);
    Thread.Sleep(12);
   }
   return false;
  }
  async void Dispatch(TcpClient incoming){
   try{await Task.Run(()=>Handle(incoming)).ConfigureAwait(false);}
   catch{}
   finally{Free(incoming);if(routes.Values.Any(path=>path.Revoked))Revoke();}
  }
  async Task Handle(TcpClient incoming){
   TcpClient outgoing=null;bool live=false;
   incoming.NoDelay=true;incoming.ReceiveTimeout=incoming.SendTimeout=15000;
   var from=incoming.GetStream();
   try{
    RelayRequest request;
    if(!Owns(incoming)){Reply(from,"403 Forbidden");return;}
    if(Volatile.Read(ref revoked)!=0){Reply(from,"502 Bad Gateway");return;}
    using(var limit=new Timer(_=>Free(incoming),null,16000,Timeout.Infinite)){
     try{request=RelayRequest.Read(from);}
     catch{Reply(from,"400 Bad Request");return;}
    }
    var selected=settings.Resolve(request.Host);
    if(selected.Kind=="reject"||request.Port==53){Reply(from,"403 Forbidden");return;}
    var route=routes[VerifiedPath.Key(selected)];
    outgoing=route.Dial(request.Host,request.Port,true);
    if(Volatile.Read(ref revoked)!=0||!Register(outgoing))throw new IOException();
    var to=outgoing.GetStream();
    Task upload;
    if(request.Tunnel){
     byte[] ok=Encoding.ASCII.GetBytes("HTTP/1.1 200 Connection Established\r\n\r\n");
     from.Write(ok,0,ok.Length);live=true;
     upload=from.CopyToAsync(to,32768);
    }else{
     to.Write(request.Head,0,request.Head.Length);
     live=true;upload=request.Upload(from,to);
    }
    var download=to.CopyToAsync(from,32768);
    var first=await Task.WhenAny(upload,download).ConfigureAwait(false);
    if(first==upload){
     await upload.ConfigureAwait(false);
     if(request.Tunnel)try{outgoing.Client.Shutdown(SocketShutdown.Send);}catch{}
    }
    await download.ConfigureAwait(false);
    Free(incoming);Free(outgoing);
    try{await upload.ConfigureAwait(false);}catch{}
   }catch{
    if(!live)try{Reply(from,"502 Bad Gateway");}catch{}
   }finally{Free(outgoing);}
  }
  public void Dispose(){
   stopped=true;if(monitor!=null)monitor.Dispose();listener.Stop();
   TcpClient[] active;lock(sockets){active=sockets.ToArray();}
   foreach(var s in active)Free(s);
   foreach(var path in routes.Values)path.Dispose();
  }
 }
}

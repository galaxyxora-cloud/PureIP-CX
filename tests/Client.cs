using System;
using System.Diagnostics;
using System.IO;
using System.Net.Sockets;
using System.Text;
using System.Threading;
class Client {
 static int Main(string[] args){
  if(args.Length<3)return 10;
  if(args[0]=="env"){
   var url=Environment.GetEnvironmentVariable("HTTPS_PROXY");
   if(String.IsNullOrEmpty(url)||url!=Environment.GetEnvironmentVariable("HTTP_PROXY")||url!=Environment.GetEnvironmentVariable("ALL_PROXY"))return 13;
   if(args.Length>3&&(args.Length!=8||args[3]!="a b"||args[4]!="c\"d"||args[5]!=""||args[6]!="e\\"||args[7]!="& %PATH% | < >"))return 14;
   var proxy=new Uri(url);
   if(!proxy.IsLoopback||proxy.Scheme!="http")return 15;
   return Connect(proxy.Port.ToString(),args[1],args[2]);
  }
  if(args[0]=="tree"){
   // Each generation sends its own request before launching the next EXE.
   int result=Connect(args[1],args[2],args[3]);
   if(result!=0)return result;
   if(args.Length==5){
    if(args[4]!="-"){
     File.WriteAllText(args[4]+".ready","1");
     for(int i=0;i<200;i++){if(File.Exists(args[4]+".done"))return 0;Thread.Sleep(80);}
     return 11;
    }
    return 0;
   }
   var line=new StringBuilder("tree "+args[1]+" "+args[2]+" "+args[3]+" \""+args[4]+"\"");
   for(int i=6;i<args.Length;i++)line.Append(" \""+args[i]+"\"");
   using(var child=Process.Start(new ProcessStartInfo(args[5],line.ToString()){UseShellExecute=false,CreateNoWindow=true})){
    if(!child.WaitForExit(25000))return 12;
    return child.ExitCode;
   }
  }
  return Connect(args[0],args[1],args[2]);
 }
 static int Connect(string port,string host,string expected){
  using(var c=new TcpClient("127.0.0.1",Int32.Parse(port))){
   c.ReceiveTimeout=7000;var stream=c.GetStream();
   var bytes=Encoding.ASCII.GetBytes("CONNECT "+host+" HTTP/1.1\r\nHost: "+host+"\r\n\r\n");
   stream.Write(bytes,0,bytes.Length);
   var r=new StreamReader(stream);string status=r.ReadLine();
   if(status==null||!status.Contains("200")){Console.WriteLine("no tunnel");return 2;}
   while(!String.IsNullOrEmpty(r.ReadLine())){}
   var ping=Encoding.ASCII.GetBytes("check\r\n");stream.Write(ping,0,ping.Length);
   var reply=r.ReadLine();Console.WriteLine(Path.GetFileName(Environment.GetCommandLineArgs()[0])+" -> "+reply);
   return reply==expected?0:1;
  }
 }
}

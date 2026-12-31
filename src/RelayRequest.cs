using System;
using System.Globalization;
using System.IO;
using System.Net;
using System.Text;
using System.Text.RegularExpressions;
using System.Threading.Tasks;

namespace PureIP {
 // One destination per connection. HTTPS stays opaque. For plain HTTP rewrite
 // to origin-form and enforce framing so a second request cannot inherit a rule.
 internal sealed class RelayRequest {
  internal string Host;
  internal int Port;
  internal bool Tunnel,Chunked;
  internal long Length;
  internal byte[] Head;
  const string Bad="请求地址或 HTTP 头无效。";
  static readonly Encoding Latin=Encoding.GetEncoding(28591);
  internal static RelayRequest Read(Stream s){
   var buffer=new byte[65536];
   for(int i=0;i<buffer.Length;i++){
    int b=s.ReadByte();if(b<0)throw new EndOfStreamException();
    buffer[i]=(byte)b;
    if(i>=3&&buffer[i-3]==13&&buffer[i-2]==10&&buffer[i-1]==13&&b==10)
     return Parse(Latin.GetString(buffer,0,i-3));
   }
   throw new InvalidOperationException(Bad);
  }
  static string Canonical(Uri u){
   Util.Require(u.UserInfo==""&&u.Fragment==""&&u.Host!=""&&u.Port>0&&u.Port<=65535,Bad);
   var host=u.DnsSafeHost.Trim('[',']').TrimEnd('.');
   Util.Require(!host.Contains("%"),Bad);
   IPAddress ip;
   return IPAddress.TryParse(host,out ip)?Reading.From(ip.ToString(),"").Ip:Util.Domain(host);
  }
  internal static RelayRequest Parse(string header){
   Util.Require(header.Length<=65536&&!Regex.IsMatch(header,@"[\x00-\x08\x0b\x0c\x0e-\x1f\x7f]"),Bad);
   var lines=header.Split(new[]{"\r\n"},StringSplitOptions.None);
   var first=lines[0].Split(' ');
   Util.Require(lines.Length<=300&&first.Length==3&&Regex.IsMatch(first[0],@"\A[A-Z][A-Z0-9_-]{0,30}\z")&&
    (first[2]=="HTTP/1.0"||first[2]=="HTTP/1.1")&&!Regex.IsMatch(first[1],@"[\\\s#]"),Bad);
   var r=new RelayRequest{Tunnel=first[0]=="CONNECT"};
   string dest=first[1];
   if(r.Tunnel){
    Util.Require(Regex.IsMatch(dest,@"\A(?:[a-zA-Z0-9.\-]+|\[[a-fA-F0-9:]+\]):\d{1,5}\z"),Bad);
    dest="http://"+dest+"/";
   }
   Uri url;
   Util.Require(Uri.TryCreate(dest,UriKind.Absolute,out url)&&url.Scheme=="http",Bad);
   r.Host=Canonical(url);r.Port=url.Port;
   string hostname=r.Host.Contains(":")?"["+r.Host+"]":r.Host;
   var normalized=new StringBuilder(first[0]+" "+url.PathAndQuery+" HTTP/1.1\r\nHost: "+hostname+(r.Port==80?"":":"+r.Port)+"\r\n");
   bool host=false,length=false;
   for(int n=1;n<lines.Length;n++){
    string line=lines[n];int split=line.IndexOf(':');
    Util.Require(split>0&&Regex.IsMatch(line.Substring(0,split),@"\A[!#$%&'*+.^_\x60|~a-zA-Z0-9\-]+\z")&&!line.Contains("\r")&&!line.Contains("\n"),Bad);
    string key=line.Substring(0,split).ToLowerInvariant(),value=line.Substring(split+1).Trim();
    if(key=="host"){
     Uri origin=null;
     Util.Require(!host&&!Regex.IsMatch(value,@"[/\\?#@\s]")&&Uri.TryCreate("http://"+value+"/",UriKind.Absolute,out origin)&&
      Util.Same(Canonical(origin),r.Host)&&origin.Port==r.Port,Bad);
     host=true;continue;
    }
    if(key=="proxy-authorization"||key=="proxy-authenticate"||key=="proxy-connection"||key=="connection"||key=="keep-alive"||key=="te")continue;
    Util.Require(key!="upgrade"&&key!="trailer",Bad);
    if(key=="content-length"){
     Util.Require(!length&&!r.Chunked&&Int64.TryParse(value,NumberStyles.None,CultureInfo.InvariantCulture,out r.Length)&&r.Length>=0,Bad);
     length=true;
    }
    if(key=="transfer-encoding"){
     Util.Require(!r.Chunked&&!length&&Util.Same(value,"chunked"),Bad);r.Chunked=true;
    }
    normalized.Append(line).Append("\r\n");
   }
   Util.Require(!r.Tunnel||!r.Chunked&&r.Length==0,Bad);
   r.Head=Latin.GetBytes(normalized.Append("Connection: close\r\n\r\n").ToString());
   return r;
  }
  static async Task CopySize(Stream from,Stream to,long n,byte[] buffer){
   while(n>0){
    int count=await from.ReadAsync(buffer,0,(int)Math.Min(n,buffer.Length)).ConfigureAwait(false);
    if(count<=0)throw new EndOfStreamException();
    await to.WriteAsync(buffer,0,count).ConfigureAwait(false);n-=count;
   }
  }
  static async Task<string> Line(Stream stream,byte[] buffer){
   int size=0;
   while(size<64){
    if(await stream.ReadAsync(buffer,size,1).ConfigureAwait(false)!=1)throw new EndOfStreamException();
    if(buffer[size++]==10){
     if(size<2||buffer[size-2]!=13)throw new IOException();
     return Encoding.ASCII.GetString(buffer,0,size-2);
    }
   }
   throw new IOException();
  }
  internal async Task Upload(Stream from,Stream to){
   byte[] temp=new byte[16384];
   if(!Chunked){await CopySize(from,to,Length,temp).ConfigureAwait(false);return;}
   while(true){
    string hex=await Line(from,temp).ConfigureAwait(false);long size;
    if(!Regex.IsMatch(hex,@"\A[0-9a-fA-F]{1,15}\z")||!Int64.TryParse(hex,NumberStyles.HexNumber,CultureInfo.InvariantCulture,out size))throw new IOException();
    await to.WriteAsync(temp,0,hex.Length+2).ConfigureAwait(false);
    await CopySize(from,to,size,temp).ConfigureAwait(false);
    if(await Line(from,temp).ConfigureAwait(false)!="")throw new IOException();
    await to.WriteAsync(temp,0,2).ConfigureAwait(false);
    if(size==0)return;
   }
  }
 }
}

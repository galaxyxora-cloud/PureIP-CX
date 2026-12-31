using System;
using System.IO;
using System.Globalization;
using System.Text;
using System.Text.RegularExpressions;
using System.Linq;

namespace PureIP {
 // Bounded HTTP/1.1 responses. Keep the connection open for the next DNS
 // operation, without consuming bytes from a following response.
 internal static class DnsHttp {
  const int Limit=65536;
  static string Line(Stream stream,int limit){
   var s=new StringBuilder();
   for(int i=0;i<limit;i++){
    int b=stream.ReadByte();if(b<0)throw new EndOfStreamException();
    if(b=='\r'){if(stream.ReadByte()!='\n')throw new IOException();return s.ToString();}
    if(b<32&&b!=9||b>=127)throw new IOException();
    s.Append((char)b);
   }
   throw new IOException();
  }
  internal static string Response(Stream stream,string content){
   string status=Line(stream,1024);
   Util.Require(Regex.IsMatch(status,@"\AHTTP/1\.1 200(?: |\z)"),"外部验证未通过，已拒绝重定向或异常状态。");
   string type="",transfer="";int length=-1,budget=16384;
   while(true){
    var line=Line(stream,budget);budget-=line.Length+2;
    if(line=="")break;
    int split=line.IndexOf(':');if(split<=0)throw new IOException();
    string key=line.Substring(0,split).ToLowerInvariant(),val=line.Substring(split+1).Trim();
    if(key=="content-type"){if(type!="")throw new IOException();type=val.Split(';')[0].Trim();}
    if(key=="transfer-encoding"){if(transfer!="")throw new IOException();transfer=val.ToLowerInvariant();}
    if(key=="content-length"&&(length!=-1||!Int32.TryParse(val,NumberStyles.None,CultureInfo.InvariantCulture,out length)||length<0||length>Limit))throw new IOException();
    if(key=="content-encoding"&&!Util.Same(val,"identity"))throw new IOException();
   }
   Util.Require(Util.Same(type,content)||content=="application/dns-json"&&Util.Same(type,"application/json"),"外部验证响应类型不符。");
   bool chunks=transfer=="chunked";
   if(chunks?length!=-1:transfer!=""||length<0)throw new IOException();
   byte[] data=new byte[Limit];int pos=0,count=0;
   do{
    int size=length;
    if(chunks){
     if(++count>512||!Int32.TryParse(Line(stream,128).Split(';')[0],NumberStyles.HexNumber,CultureInfo.InvariantCulture,out size)||size<0||size>Limit-pos)throw new IOException();
     if(size==0){if(Line(stream,1024)!="")throw new IOException();break;}
    }
    while(size>0){
     int read=stream.Read(data,pos,size);if(read==0)throw new EndOfStreamException();
     pos+=read;size-=read;
    }
    if(chunks&&Line(stream,2)!="")throw new IOException();
   }while(chunks);
   return Util.U8.GetString(data,0,pos);
  }
 }
}

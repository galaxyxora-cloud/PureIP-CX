using System;
using System.IO;
using PureIP;
class Maker {
 [STAThread]static void Main(){
  File.WriteAllBytes(@"docs\CX.png",Brand.Png(512,2));
  for(int i=0;i<4;i++)File.WriteAllBytes(@"docs\cx-"+i+".png",Brand.Png(128,i));
  File.WriteAllBytes(@"assets\PureIP.ico",Brand.Ico(2));
 }
}

using System.IO;
using System.Windows;
using System.Windows.Media.Imaging;
using System.Windows.Media;
namespace PureIP {
 // One continuous C stroke rises to form the first diagonal of X.
 internal static class Brand {
  internal static byte[] Png(int size,int theme){
   var v=new DrawingVisual();
   using(var d=v.RenderOpen())d.DrawImage(Draw(true,theme),new Rect(0,0,size,size));
   var bmp=new RenderTargetBitmap(size,size,96,96,PixelFormats.Pbgra32);bmp.Render(v);
   var encoder=new PngBitmapEncoder();encoder.Frames.Add(BitmapFrame.Create(bmp));
   using(var ms=new MemoryStream()){encoder.Save(ms);return ms.ToArray();}
  }
  internal static byte[] Ico(int theme){
   int[] sizes={16,20,24,32,40,48,64,96,128,256};
   using(var file=new MemoryStream())using(var writer=new BinaryWriter(file)){
    writer.Write((short)0);writer.Write((short)1);writer.Write((short)sizes.Length);
    int pos=6+sizes.Length*16;byte[][] data=new byte[sizes.Length][];
    for(int i=0;i<sizes.Length;i++){
     int s=sizes[i];data[i]=Png(s,theme);
     writer.Write((byte)s);writer.Write((byte)s);writer.Write((short)0);writer.Write((short)1);writer.Write((short)32);
     writer.Write(data[i].Length);writer.Write(pos);pos+=data[i].Length;
    }
    foreach(var bytes in data)writer.Write(bytes);
    writer.Flush();return file.ToArray();
   }
  }
  static Color C(string c){return (Color)ColorConverter.ConvertFromString("#"+c);}
  static Brush Grad(string a,string b,double angle){return new LinearGradientBrush(C(a),C(b),angle);}
  // Tile, glow, lower reflection, C stroke, X stroke. Keep the same silhouette.
  static readonly string[][] tints={
   new[]{"007B70","003D40","EC13CDB0","A7118B79","FFFFFF","D3FFF3","BFFFE7","40EDBA"},
   new[]{"E2EEFF","B7CBF3","ECFFFFFF","A7ABCFFF","1144A9","092264","1BA4FF","184FD0"},
   new[]{"1745AB","041643","EC1E8BFF","A73F53E0","FFFFFF","DAEDFF","97EBFF","289DFF"},
   new[]{"28313D","06090D","CE4C606C","98403D4E","FFFFFF","D6E2EB","B8FFF2","5BD9BF"}
  };
  public static DrawingImage Draw(bool tile,int theme=2){
   var t=tints[theme];
   var group=new DrawingGroup();
   using(var d=group.Open()){
    if(tile){
     var squircle=Geometry.Parse("M50 1 C74 1 83 1 91 9 C99 17 99 26 99 50 C99 74 99 83 91 91 C83 99 74 99 50 99 C26 99 17 99 9 91 C1 83 1 74 1 50 C1 26 1 17 9 9 C17 1 26 1 50 1 Z");
     d.DrawGeometry(Grad(t[0],t[1],66),null,squircle);
     d.PushClip(squircle);
     var halo=new RadialGradientBrush(C(t[2]),C("00"+t[2].Substring(2)));
     d.DrawEllipse(halo,null,new Point(84,9),72,83);
     d.DrawEllipse(new RadialGradientBrush(C(t[3]),C("00"+t[3].Substring(2))),null,new Point(8,99),80,56);
     d.Pop();
     d.DrawGeometry(null,new Pen(Grad("80FFFFFF","16000000",55),1.2),squircle);
    }
    var white=tile?Grad(t[4],t[5],75):Brushes.Black as Brush;
    var diagonal=tile?Grad(t[6],t[7],120):Brushes.Black as Brush;
    d.DrawGeometry(white,null,Geometry.Parse("M37 26 C44 26 51 29 56 36 L59.2 40.3 L52.6 48.3 L48 42 C45 38 42 36 37 36 C29 36 23 42 23 50 C23 58 29 64 37 64 C44 64 48 60 53 53 C50 58 47 67 42 71 L38 73 L36 74 C23 74 13 64 13 50 C13 36 23 26 37 26 Z"));
    d.DrawGeometry(white,null,Geometry.Parse("M64.1 59.5 L70.7 50.8 L87 73 H78 Q74.5 73 72 69.5Z"));
    d.DrawGeometry(diagonal,null,Geometry.Parse("M36 74 C43 71 48 59.5 53 53 L70 31 Q73 27 77 27 H85 L59.5 61 Q50 74 36 74Z"));
   }
   group.Freeze();return new DrawingImage(group);
  }
 }
}

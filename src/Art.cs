using System;
using System.Linq;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Controls;
using System.Windows.Shapes;
using System.Windows.Interop;
using System.Reflection;
using System.IO;
using ShapePath=System.Windows.Shapes.Path;
namespace PureIP {
 public class Skin {
  public static readonly string[] Names={"玉石青","冰川白","午夜蓝","曜石黑"};
  public static readonly string[] Chips={"008874","FFFFFF","254D89","0D1117"};
  static readonly string[][] Colors={
   new[]{"14202D","596879","007762","008676","007466","F8FAFC"},
   new[]{"172338","53637A","3459BF","456CDD","345ABF","F8FAFC"},
   new[]{"F5F8FF","B9C9E0","8FC9FF","2969D3","255AC5","0D192B"},
   new[]{"EFF3F8","ABB6C5","66DAC0","07826F","087264","0D1117"}
  };
  public int Id;
  public bool Dark;
  public Brush Ink,Sub,Accent,Button,Panel,Card,Edge,Line,Soft,Field,Base,Nav,Surface,Strong,Good,Warm,Red,Header;
  public string[] C;
  public static Color ColorOf(string hex){return (Color)ColorConverter.ConvertFromString("#"+hex);}
  public static Brush B(string hex){var b=new SolidColorBrush(ColorOf(hex));b.Freeze();return b;}
  public static Brush Linear(double angle,params string[] hex){
   var b=new LinearGradientBrush(ColorOf(hex.First()),ColorOf(hex.Last()),angle);
   b.GradientStops.Clear();
   for(int i=0;i<hex.Length;i++)b.GradientStops.Add(new GradientStop(ColorOf(hex[i]),(double)i/(hex.Length-1)));
   b.Freeze();return b;
  }
  public Skin(int id){
   Id=id;C=Colors[id];Dark=id>=2;
   Ink=B(C[0]);Sub=B(C[1]);Accent=B(C[2]);Button=Linear(65,C[3],C[4]);Base=B(C[5]);
   Panel=B(Dark?id==2?"121F34":"11171F":id==1?"EFF3FA":"F0F4F7");
   Card=B(Dark?id==2?"15243A":"161C24":"FFFFFF");Edge=B(Dark?id==2?"2A3D57":"2B333F":"E2E8F0");
   Line=B(Dark?"21C3D7F4":"EAF0F5");Field=B(Dark?"151A2433":"FFFFFF");
   Soft=B((Dark?"21":"13")+C[2]);Nav=B(Dark?id==2?"233C62":"1A3736":id==1?"DDE7FF":"DBF0ED");
   Surface=B(Dark?id==2?"172A43":"191F27":"FFFFFF");Strong=B(Dark?id==2?"213650":"272F3A":"FFFFFF");
   Good=B(Dark?"50E4AC":"078357");Warm=B(Dark?"FFD483":"965112");Red=B(Dark?"FF9DAB":"B43143");
   Header=B(Dark?id==2?"0B1B30":"10151B":"EFF2F6");
  }
 }
 internal static class Art {
  static readonly Dictionary<string,string> Icons=new Dictionary<string,string>{
   {"terminal","M4 4 H20 Q22 4 22 6 V18 Q22 20 20 20 H4 Q2 20 2 18 V6 Q2 4 4 4Z M6 9 L9 12 L6 15 M12 15 H17"},
   {"settings","M10 2 H14 L14.5 4.5 L17 5.8 L19.5 5 L22 9 L20 11 V13 L22 15 L19.5 19 L17 18.2 L14.5 19.5 L14 22 H10 L9.5 19.5 L7 18.2 L4.5 19 L2 15 L4 13 V11 L2 9 L4.5 5 L7 5.8 L9.5 4.5Z M8.5 12 A3.5 3.5 0 1 1 15.5 12 A3.5 3.5 0 1 1 8.5 12"},
   {"direct","M5 5 V11 Q5 15 9 15 H20 M15 10 L20 15 L15 20"},
   {"pin","M20 10 C20 15 12 22 12 22 C12 22 4 15 4 10 A8 8 0 1 1 20 10Z M9 10 A3 3 0 1 0 15 10 A3 3 0 1 0 9 10"},
   {"signal","M4 19 V16 M9 19 V12 M14 19 V8 M19 19 V4"},
   {"apps","M3 5 Q3 3 5 3 H8 Q10 3 10 5 V8 Q10 10 8 10 H5 Q3 10 3 8Z M14 5 Q14 3 16 3 H19 Q21 3 21 5 V8 Q21 10 19 10 H16 Q14 10 14 8Z M3 16 Q3 14 5 14 H8 Q10 14 10 16 V19 Q10 21 8 21 H5 Q3 21 3 19Z M14 16 Q14 14 16 14 H19 Q21 14 21 16 V19 Q21 21 19 21 H16 Q14 21 14 19Z"},
   {"route","M5 14 V7 M8 5 H16 M19 8 V17 M16 19 H8 M2 5 A3 3 0 1 0 8 5 A3 3 0 1 0 2 5 M16 5 A3 3 0 1 0 22 5 A3 3 0 1 0 16 5 M16 19 A3 3 0 1 0 22 19 A3 3 0 1 0 16 19 M2 19 A3 3 0 1 0 8 19 A3 3 0 1 0 2 19"},
   {"globe","M2 12 A10 10 0 1 0 22 12 A10 10 0 1 0 2 12 M2 12 H22 M12 2 C6 6 6 18 12 22 C18 18 18 6 12 2Z"},
   {"pulse","M2 12 H7 L10 3 L14 21 L17 12 H22"},
   {"code","M8 7 L3 12 L8 17 M16 7 L21 12 L16 17 M14 4 L10 20"},
   {"clock","M4 8 A9 9 0 1 1 3 15 M3 3 V9 H9 M12 7 V12 L16 14"},
   {"plus","M4 12 H20 M12 4 V20"},
   {"down","M6 9 L12 15 L18 9"},
   {"next","M9 6 L15 12 L9 18"},
   {"check","M4 12 L10 18 L21 6"},
   {"close","M5 5 L19 19 M5 19 L19 5"},
   {"min","M4 12 H20"},
   {"max","M5 5 H19 V19 H5Z"},
   {"refresh","M20.5 10 A8.8 8.8 0 0 0 5 6 L3 9 M3 4 V9 H8 M3.5 14 A8.8 8.8 0 0 0 19 18 L21 15 M21 20 V15 H16"},
   {"search","M17.5 10.2 A7.3 7.3 0 1 1 2.9 10.2 A7.3 7.3 0 1 1 17.5 10.2 M15.5 15.5 L21 21"},
   {"more","M4 12 H4.4 M11.8 12 H12.2 M19.6 12 H20"},
   {"arrow","M5 19 L19 5 M6 5 H19 V18"},
   {"layers","M2 8 L12 3 L22 8 L12 13Z M3 12 L12 17 L21 12 M3 16 L12 21 L21 16"},
   {"link","M9 15 L15 9 M10 6 L12 4 A5.65 5.65 0 0 1 20 12 L18 14 M14 18 L12 20 A5.65 5.65 0 0 1 4 12 L6 10"},
   {"shield","M12 2 L20 5 V11 Q20 18 12 22 Q4 18 4 11 V5Z M8 11 L11 14 L16 9"},
   {"info","M2 12 A10 10 0 1 1 22 12 A10 10 0 1 1 2 12 M12 11 V17 M12 7 V7.3"},
   {"copy","M9 9 H20 V21 H9Z M5 15 H3 V3 H14 V5"},
   {"dots","M5 6 H19 M5 12 H19 M5 18 H19"},
   {"edit","M4 16 L16 4 Q18 2 20 4 Q22 6 20 8 L8 20 L3 21Z M14 6 L18 10"},
   {"server","M3 4 H21 V10 H3Z M3 14 H21 V20 H3Z M7 7 H8 M7 17 H8"},
   {"filter","M3 7 H9 M13 7 H21 M3 17 H13 M17 17 H21 M9 7 A2 2 0 1 1 13 7 A2 2 0 1 1 9 7 M13 17 A2 2 0 1 1 17 17 A2 2 0 1 1 13 17"},
   {"laptop","M4 5 H20 V16 H4Z M2 19 H22"},
   {"palette","M12 3 A9 9 0 1 0 12 21 Q15 21 14 18 Q13 15 17 15 Q22 16 21 11 Q20 3 12 3Z M7 13 V13.3 M9 8 V8.3 M14 7 V7.3 M17 10 V10.3"},
   {"switch","M3 8 H20 L15 3 M21 16 H4 L9 21"}
  };
  public static FrameworkElement Glyph(string id,Brush brush,double size){
   var canvas=new Canvas{Width=24,Height=24};
   canvas.Children.Add(new ShapePath{Data=Geometry.Parse(Icons[id]),Stroke=brush,StrokeThickness=id=="more"?3.8:1.85,StrokeStartLineCap=PenLineCap.Round,StrokeEndLineCap=PenLineCap.Round,StrokeLineJoin=PenLineJoin.Round});
   return new Viewbox{Width=size,Height=size,Child=canvas,Stretch=Stretch.Uniform,VerticalAlignment=VerticalAlignment.Center};
  }
  static readonly BitmapSource[] logos=new BitmapSource[4];
  public static BitmapSource Logo(int theme){
   if(logos[theme]==null){
    var visual=new DrawingVisual();
    using(var d=visual.RenderOpen())d.DrawImage(Brand.Draw(true,theme),new Rect(0,0,128,128));
    var frame=new RenderTargetBitmap(128,128,96,96,PixelFormats.Pbgra32);
    frame.Render(visual);frame.Freeze();logos[theme]=frame;
   }
   return logos[theme];
  }
  static readonly Dictionary<string,ImageSource> icons=new Dictionary<string,ImageSource>(StringComparer.OrdinalIgnoreCase);
  public static FrameworkElement AppIcon(ProgramRule a,Skin skin,int size){
   ImageSource img=null;
   if(!icons.TryGetValue(a.Path,out img)){
    if(a.Path!=""&&File.Exists(a.Path)){
     try{
      using(var ico=System.Drawing.Icon.ExtractAssociatedIcon(a.Path)){
       if(ico!=null){img=Imaging.CreateBitmapSourceFromHIcon(ico.Handle,Int32Rect.Empty,BitmapSizeOptions.FromEmptyOptions());img.Freeze();}
      }
     }catch{}
    }
    icons[a.Path]=img;
   }
   if(img!=null)return new Image{Source=img,Width=size,Height=size};
   if(a.Preset=="chrome"){
    var group=new DrawingGroup();
    using(var d=group.Open()){
     d.DrawEllipse(Skin.B("FBBB05"),null,new Point(50,50),50,50);
     d.DrawGeometry(Skin.B("E94335"),null,Geometry.Parse("M7 25 A50 50 0 0 1 93.3 25 L50 25 L29 62Z"));
     d.DrawGeometry(Skin.B("36A853"),null,Geometry.Parse("M7 25 A50 50 0 0 0 50 100 L72 62 L29 62Z"));
     d.DrawEllipse(Skin.B("3981EF"),new Pen(Brushes.White,5),new Point(50,50),22,22);
    }
    return new Image{Source=new DrawingImage(group),Width=size,Height=size};
   }
   return Glyph("apps",skin.Accent,size-5);
  }
 }
}

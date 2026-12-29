using System;
using System.IO;
using System.Linq;
using System.Text;
using System.Reflection;
using System.Diagnostics;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.Windows.Markup;
using System.Runtime.InteropServices;
using System.Security.Cryptography;

[assembly: AssemblyTitle("纯净ip配置器 · 安装")]
[assembly: AssemblyProduct("纯净ip配置器 · 安装")]
[assembly: AssemblyCompany("Chengxu · CX")]

namespace PureIP {
 internal class Setup : Window {
  public const string Product="纯净ip配置器";
  public const string NameExe=Product+".exe";
  TextBox location;
  TextBlock status;
  Button main,choose;
  string installed;
  static Brush B(string s){return new SolidColorBrush((Color)ColorConverter.ConvertFromString("#"+s));}
  static string Suggest(){
   try{
    var system=Path.GetPathRoot(Environment.SystemDirectory);
    foreach(var drive in DriveInfo.GetDrives().OrderBy(d=>d.Name.StartsWith("D:",StringComparison.OrdinalIgnoreCase)?0:1)){
     if(drive.Name.StartsWith("C:",StringComparison.OrdinalIgnoreCase)||String.Equals(drive.Name,system,StringComparison.OrdinalIgnoreCase)||drive.DriveType!=DriveType.Fixed)continue;
     if(drive.IsReady)return Path.Combine(drive.RootDirectory.FullName,"Apps",Product);
    }
   }catch{}
   return "";
  }
  static string Destination(string path){
   if(String.IsNullOrWhiteSpace(path))throw new InvalidOperationException("请选择安装文件夹。");
   string dir=path.Trim().TrimEnd('\\');
   if(dir.Length<3||dir[1]!=':'||dir[2]!='\\'||dir.IndexOfAny(new[]{'*','?','"','<','>','|'})!=-1||new DriveInfo(dir.Substring(0,1)).DriveType!=DriveType.Fixed)throw new InvalidOperationException("请选择本地磁盘的独立文件夹。");
   dir=Path.GetFullPath(dir);
   if(dir.Length>194)throw new InvalidOperationException("路径过长，请选择一个较短的文件夹。");
   if(!String.Equals(Path.GetFileName(dir),Product,StringComparison.OrdinalIgnoreCase))dir=Path.Combine(dir,Product);
   return dir;
  }
  static string Install(string path){
   string dir=Destination(path);string target=Path.Combine(dir,NameExe);
   if(File.Exists(target)){
    var existing=FileVersionInfo.GetVersionInfo(target);
    if(existing.ProductName!=Product)throw new InvalidOperationException("目标已有同名文件，请选择其他文件夹。");
    foreach(var p in Process.GetProcessesByName(Product))using(p){
     try{if(String.Equals(p.MainModule.FileName,target,StringComparison.OrdinalIgnoreCase))throw new IOException();}catch(System.ComponentModel.Win32Exception){}
    }
   }
   Directory.CreateDirectory(dir);
   if((File.GetAttributes(dir)&FileAttributes.ReparsePoint)!=0)throw new InvalidOperationException("请在普通文件夹中安装。");
   string temp=Path.Combine(dir,"CX-"+Guid.NewGuid().ToString("N")+".tmp");
   try{
    using(var stream=Assembly.GetExecutingAssembly().GetManifestResourceStream("PureIP.App")){
     using(var f=new FileStream(temp,FileMode.CreateNew,FileAccess.Write,FileShare.None)){stream.CopyTo(f);f.Flush(true);}
     stream.Position=0;
     using(var check=SHA256.Create())using(var f=File.OpenRead(temp)){
      var a=check.ComputeHash(stream);var b=check.ComputeHash(f);
      if(!a.SequenceEqual(b))throw new InvalidOperationException("安装包校验失败。");
     }
    }
    if(File.Exists(target)){
     if((File.GetAttributes(target)&FileAttributes.ReparsePoint)!=0)throw new InvalidOperationException("未替换链接文件。");
     File.Replace(temp,target,null);
    }else File.Move(temp,target);
   }finally{if(File.Exists(temp))File.Delete(temp);}
   return target;
  }
  static TextBlock Text(string s,double size,bool bold=false){
   return new TextBlock{Text=s,Foreground=B(bold?"132239":"58677C"),FontSize=size,FontWeight=bold?FontWeights.SemiBold:FontWeights.Normal,TextWrapping=TextWrapping.Wrap,VerticalAlignment=VerticalAlignment.Center};
  }
  static Button Command(string label,bool accent=false){
   return new Button{Content=label,FontWeight=FontWeights.SemiBold,Foreground=accent?Brushes.White:B("1D3651"),Background=accent?B("235FCC"):Brushes.White,Height=36,Padding=new Thickness(16,0,16,0),BorderThickness=new Thickness(accent?0:1),BorderBrush=B("DCE4ED")};
  }
  public Setup(){
   Title=Product+" · 安装";Background=B("F8FAFC");Width=560;Height=401;
   ResizeMode=ResizeMode.CanMinimize;WindowStartupLocation=WindowStartupLocation.CenterScreen;
   FontFamily=new FontFamily("Segoe UI, Microsoft YaHei UI, Microsoft YaHei");FontSize=14;UseLayoutRounding=true;
   using(var input=Assembly.GetExecutingAssembly().GetManifestResourceStream("Controls.xaml"))Resources=(ResourceDictionary)XamlReader.Load(input);
   Resources["Over"]=B("11033754");Resources["Focus"]=B("1A66CF");Resources["Ink"]=B("132239");
   using(var input=Assembly.GetExecutingAssembly().GetManifestResourceStream("PureIP.ico"))Icon=BitmapDecoder.Create(input,BitmapCreateOptions.PreservePixelFormat,BitmapCacheOption.OnLoad).Frames.Last();
   var pane=new StackPanel{Margin=new Thickness(30,26,30,22)};Content=new Border{Background=Background,Child=pane};
   var header=new StackPanel{Orientation=Orientation.Horizontal,Margin=new Thickness(0,0,0,22)};
   header.Children.Add(new Image{Source=Icon,Width=58,Height=58});
   var line=new StackPanel{Margin=new Thickness(16,0,0,0)};
   line.Children.Add(Text(Product,22,true));line.Children.Add(Text("CHENGXU    /    Windows   "+ProductVersion.Value,12));
   header.Children.Add(line);pane.Children.Add(header);
   pane.Children.Add(Text("安装位置",14,true));
   var row=new DockPanel{Margin=new Thickness(0,9,0,12)};
   choose=Command("浏览…");choose.Margin=new Thickness(10,0,0,0);DockPanel.SetDock(choose,Dock.Right);row.Children.Add(choose);
   location=new TextBox{Text=Suggest(),IsReadOnly=false,Padding=new Thickness(9,0,9,0)};
   row.Children.Add(new Border{Background=Brushes.White,CornerRadius=new CornerRadius(9),BorderThickness=new Thickness(1),BorderBrush=B("DCE4ED"),Child=location});
   pane.Children.Add(row);pane.Children.Add(Text("安装到独立目录。偏好和备份保存在程序旁的 CX-Data 文件夹，不安装额外服务，不修改系统代理。",13));
   status=Text("",12.5);status.Height=52;status.Foreground=B("A04314");pane.Children.Add(status);
   var commands=new StackPanel{Orientation=Orientation.Horizontal,HorizontalAlignment=HorizontalAlignment.Right};
   var cancel=Command("关闭");cancel.Margin=new Thickness(0,0,10,0);cancel.Click+=(o,e)=>Close();
   main=Command("开始安装",true);main.Click+=(o,e)=>Run();
   commands.Children.Add(cancel);commands.Children.Add(main);pane.Children.Add(commands);
   choose.Click+=(o,e)=>{
    using(var dlg=new System.Windows.Forms.FolderBrowserDialog()){
     dlg.Description="请选择父目录，将在其下创建“纯净ip配置器”。";
     try{if(location.Text.Length>=3&&Directory.Exists(Path.GetPathRoot(location.Text)))dlg.SelectedPath=Path.GetPathRoot(location.Text);}catch(ArgumentException){}
     if(dlg.ShowDialog()==System.Windows.Forms.DialogResult.OK){
      try{location.Text=Destination(Path.GetPathRoot(dlg.SelectedPath)==dlg.SelectedPath?Path.Combine(dlg.SelectedPath,Product):dlg.SelectedPath);}catch(Exception ex){status.Text=ex.Message;}
     }
    }
   };
  }
  void Run(){
   try{
    if(installed!=null){Process.Start(new ProcessStartInfo(installed){WorkingDirectory=Path.GetDirectoryName(installed)});Close();return;}
    string dest=Destination(location.Text);
    if(dest.StartsWith("C:",StringComparison.OrdinalIgnoreCase)&&MessageBox.Show(this,"你选择了 C 盘，确定使用这个位置？",Title,MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
    string previous=Path.Combine(dest,NameExe);
    if(File.Exists(previous)){
     var info=FileVersionInfo.GetVersionInfo(previous);
     if(info.ProductName!=Product)throw new InvalidOperationException("目标已有同名文件，请选择其他文件夹。");
     var installedVersion=new Version(info.FileMajorPart,info.FileMinorPart,info.FileBuildPart);
     string change=installedVersion>new Version(ProductVersion.Value)?"将降级应用，旧版可能无法读取新方案。请先备份。":"将保留 CX-Data 和已有备份。";
     if(MessageBox.Show(this,"当前 "+installedVersion+"  →  "+ProductVersion.Value+"\n"+change+"继续吗？",Title,MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)return;
    }
    installed=Install(dest);location.Text=dest;location.IsReadOnly=true;choose.IsEnabled=false;
    status.Text="安装完成。可直接打开应用，或从安装目录启动。";status.Foreground=B("007A64");main.Content="打开应用";
   }catch(InvalidOperationException e){status.Text=e.Message;}catch{status.Text="请关闭旧版应用并选择可写入的文件夹。";}
  }
#if SETUPTEST
  internal static void Check(){
   string s=Suggest();if(s.StartsWith("C:",StringComparison.OrdinalIgnoreCase))throw new Exception("C default");
   Console.WriteLine("Default: "+s);
   string root=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"setup-test-"+Guid.NewGuid().ToString("N"));
   // The fixture stays under build, even if the developer checked out on the system drive.
   string target=Install(root);
   if(!File.ReadAllBytes(target).SequenceEqual(File.ReadAllBytes(NameExe)))throw new Exception("mismatch");
   string data=Path.Combine(Path.GetDirectoryName(target),"CX-Data");Directory.CreateDirectory(data);File.WriteAllText(Path.Combine(data,"keep.txt"),"keep");
   Install(root);
   if(File.ReadAllText(Path.Combine(data,"keep.txt"))!="keep")throw new Exception("upgrade lost data");
   var window=new Setup();var frame=(FrameworkElement)window.Content;
   frame.Measure(new Size(544,362));frame.Arrange(new Rect(0,0,544,362));frame.UpdateLayout();
   var bmp=new RenderTargetBitmap(544,362,96,96,PixelFormats.Pbgra32);bmp.Render(frame);
   var png=new PngBitmapEncoder();png.Frames.Add(BitmapFrame.Create(bmp));using(var f=File.Create(@"build\setup.png"))png.Save(f);
   Console.WriteLine("PASS installer, binary match, upgrade data preservation");
  }
#endif
  [STAThread]static void Main(){
   AppContext.SetSwitch("Switch.System.Windows.DoNotScaleForDpiChanges",false);var app=new Application();
#if SETUPTEST
   Console.OutputEncoding=Encoding.UTF8;Check();
#else
   app.Run(new Setup());
#endif
  }
 }
}

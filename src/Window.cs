using System;
using System.Collections.Generic;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Input;
using System.Windows.Shell;
using System.Windows.Automation;
using System.Windows.Markup;
using System.Windows.Threading;
using System.Threading.Tasks;
using System.IO;
using System.Linq;
using System.Reflection;
using System.Diagnostics;
using System.Threading;
using System.Runtime.InteropServices;
namespace PureIP {
 internal static class Program {
  [DllImport("user32.dll")]static extern bool SetForegroundWindow(IntPtr h);
  [DllImport("user32.dll")]static extern bool ShowWindowAsync(IntPtr h,int cmd);
  [STAThread]static void Main(string[] args){
   if(args.Length>0&&args[0]=="--capture-session"){Environment.ExitCode=CaptureController.Execute(args);return;}
   if(args.Length>0&&new[]{"--terminal","--run","--launch","--list-vpns","--list-apps","--check-app"}.Contains(args[0])){Environment.ExitCode=Terminal.Execute(args);return;}
   AppContext.SetSwitch("Switch.System.Windows.DoNotScaleForDpiChanges",false);
#if SOFTWARE
   RenderOptions.ProcessRenderMode=System.Windows.Interop.RenderMode.SoftwareOnly;
#endif
   bool created;
   using(var mutex=new Mutex(true,@"Local\PureIPConfigurator_183EF3C9",out created)){
    if(!created){
     using(var self=Process.GetCurrentProcess())
      foreach(var p in Process.GetProcessesByName(self.ProcessName))using(p){
       try{if(p.Id!=self.Id&&p.MainWindowHandle!=IntPtr.Zero&&Util.Same(self.MainModule.FileName,p.MainModule.FileName)){ShowWindowAsync(p.MainWindowHandle,9);SetForegroundWindow(p.MainWindowHandle);break;}}catch{}
      }
     return;
    }
    try{
     var app=new Application();
     app.DispatcherUnhandledException+=(o,e)=>{e.Handled=true;MessageBox.Show(Util.Message(e.Exception),"纯净ip配置器",MessageBoxButton.OK,MessageBoxImage.Warning);};
     app.Run(new MainWindow(false,args.Contains("--standalone")));
    }catch(Exception e){MessageBox.Show(Util.Message(e),"纯净ip配置器",MessageBoxButton.OK,MessageBoxImage.Warning);}
   }
  }
 }
 internal partial class MainWindow:Window {
  internal Session session;
  internal Engine engine=new Engine();
  internal Plan plan=new Plan();
  internal List<ProgramRule> inventory=new List<ProgramRule>();
  internal Skin skin;
  internal string problem="",baseline="",filter="全部",query="";
  internal int page=0;
  internal bool busy,loaded,offline,applying,standalone;
  bool closing;
  readonly bool testMode;
  internal string previewDesktop="";
  internal HashSet<string> running=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
  internal HashSet<string> foreground=new HashSet<string>(StringComparer.OrdinalIgnoreCase);
  internal bool initialPreset;
  DateTime lastActive;
  bool refreshing;
  HashSet<ProgramRule> activePrograms=new HashSet<ProgramRule>();
  ProgramIndex owners;
  void IndexPrograms(){
   owners=new ProgramIndex(plan.Programs);
   activePrograms=new HashSet<ProgramRule>(running.Select(owners.Owner).Where(a=>a!=null));
  }
  internal bool IsRunning(ProgramRule a){
   return running.Contains(a.Path)||activePrograms.Contains(a);
  }
  void OnReturn(){
   if(!loaded||dialog!=null||busy||refreshing||DateTime.UtcNow-lastActive<TimeSpan.FromSeconds(4))return;
   lastActive=DateTime.UtcNow;refreshing=true;
   var current=session;int oldPage=page;var prior=engine;
   BackgroundJob(()=>{
    var paths=Catalog.RunningPaths();Engine e=null;
    if(current!=null&&oldPage!=IndependentPage){
     current.Profile.Check();
     var y=Profile.Text(current.Profile.Config);
     Util.Require(Util.Hash(y)==current.ConfigHash,"订阅配置有更新，请刷新。");
     e=new Control(y).Inspect(oldPage==3,prior);e.Rules.Clear();
    }
    var vpn=oldPage==VpnPage||oldPage==IndependentPage?ReadVpns(e??prior,paths,current):null;
    return new{paths,e,vpn,front=Catalog.WindowApps()};
   },v=>{
    refreshing=false;if(busy||dialog!=null||session!=current)return;
    bool changed=!running.SetEquals(v.paths)||!foreground.SetEquals(v.front)||v.e!=null&&
     (engine.Chain(engine.Main)!=v.e.Chain(v.e.Main)||engine.Tun!=v.e.Tun||engine.Mode!=v.e.Mode||
      engine.Resolve(plan.Default)!=v.e.Resolve(plan.Default)||plan.Programs.Any(a=>engine.Resolve(a.Target)!=v.e.Resolve(a.Target)));
    running=v.paths;foreground=v.front;if(v.e!=null){engine=v.e;current.Engine=engine;}
    if((page==VpnPage||page==IndependentPage)&&v.vpn!=null&&!vpnRefreshing){AcceptSnapshot(v.vpn);Draw();}
    else if(oldPage==page&&page==0&&changed&&query==""&&!(Keyboard.FocusedElement is TextBox))Draw();
    else if(page==0&&changed)FilterRows();
    else if((page==3&&oldPage==3)||(page==1&&changed))Draw();
   },err=>{refreshing=false;if(!busy&&dialog==null)Flash(Util.Message(err),true);});
  }
  Grid root,layout,main,body,foot,header,dialog;
  internal static string[] Titles={"应用分流","节点与链路","域名与 DNS","连接检查","YAML 预览","历史备份","本机 VPN","独立分流"};
  internal static string[] Signs={"apps","route","globe","pulse","code","clock","laptop","shield"};
  static string ThemeFile{get{return Path.Combine(Util.Root,"theme.txt");}}
  internal static int ReadTheme(){
   try{
    int t;
    if(File.Exists(ThemeFile)&&Int32.TryParse(File.ReadAllText(ThemeFile),out t)&&t>=0&&t<Skin.Names.Length)return t;
   }catch{}
   return 2;
  }
  internal MainWindow(bool test=false,bool localOnly=false){
   standalone=localOnly;offline=localOnly;if(standalone)page=VpnPage;
   testMode=test;Title="纯净ip配置器";
   WindowStyle=WindowStyle.None;ResizeMode=ResizeMode.CanResize;
   WindowChrome.SetWindowChrome(this,new WindowChrome{CaptionHeight=0,CornerRadius=new CornerRadius(16),ResizeBorderThickness=new Thickness(6),GlassFrameThickness=new Thickness(0),UseAeroCaptionButtons=false});
   UseLayoutRounding=true;SnapsToDevicePixels=true;
   TextOptions.SetTextFormattingMode(this,TextFormattingMode.Display);
   TextOptions.SetTextRenderingMode(this,TextRenderingMode.Auto);
   RenderOptions.SetBitmapScalingMode(this,BitmapScalingMode.HighQuality);
   FontFamily=new FontFamily("Segoe UI, Microsoft YaHei UI, Microsoft YaHei");FontSize=14;
   WindowStartupLocation=WindowStartupLocation.CenterScreen;
   Width=Math.Min(1140,SystemParameters.WorkArea.Width-24);Height=Math.Min(795,SystemParameters.WorkArea.Height-20);
   MinWidth=Math.Min(925,Width);MinHeight=Math.Min(615,Height);
   using(var f=Assembly.GetExecutingAssembly().GetManifestResourceStream("Controls.xaml"))Resources=(ResourceDictionary)XamlReader.Load(f);
   skin=new Skin(ReadTheme());Icon=Art.Logo(skin.Id);
   StateChanged+=(o,e)=>{if(root!=null)root.Margin=WindowState==WindowState.Maximized?new Thickness(7):new Thickness(0);};
   PreviewKeyDown+=(o,e)=>{
    if(e.Key==Key.Escape&&dialog!=null&&!applying){Back();e.Handled=true;}
    if(dialog==null&&!busy&&e.Key==Key.F5){Renew();e.Handled=true;}
    if(!offline&&page!=IndependentPage&&dialog==null&&!busy&&Keyboard.Modifiers==ModifierKeys.Control&&e.Key==Key.S){ConfirmApply();e.Handled=true;}
   };
   Closing+=(o,e)=>{
    if(applying||testing){e.Cancel=true;if(testing)Notify("正在核实出口，检测结束并释放临时内核后即可关闭。");return;}
    if(!test&&loaded&&Edited()&&MessageBox.Show(this,"退出会放弃未应用的编辑。仍要退出吗？",Title,MessageBoxButton.YesNo,MessageBoxImage.Question,MessageBoxResult.No)!=MessageBoxResult.Yes)e.Cancel=true;
    if(!e.Cancel)closing=true;
   };
   if(!test){busy=true;Draw();Loaded+=(o,e)=>LoadAll(false,false);Activated+=(o,e)=>OnReturn();}
  }
  static Thickness Space(double left=0,double top=0,double right=0,double bottom=0){return new Thickness(left,top,right,bottom);}
  internal TextBlock Txt(string value,double size=14,Brush color=null,bool bold=false){
   var t=new TextBlock{Text=value??"",FontSize=size,Foreground=color??skin.Ink,FontWeight=bold?FontWeights.SemiBold:FontWeights.Normal,VerticalAlignment=VerticalAlignment.Center,TextTrimming=TextTrimming.CharacterEllipsis};
   return t;
  }
  TextBlock Para(string text,double size=13,Brush color=null){
   var t=Txt(text,size,color??skin.Sub);t.TextWrapping=TextWrapping.Wrap;t.LineHeight=size*1.65;t.TextTrimming=TextTrimming.None;return t;
  }
  static T MarginOf<T>(T item,double left=0,double top=0,double right=0,double bottom=0) where T:FrameworkElement{item.Margin=Space(left,top,right,bottom);return item;}
  static GridLength Unit(double n){return n<0?new GridLength(-n,GridUnitType.Star):n==0?GridLength.Auto:new GridLength(n);}
  static Grid Rows(params double[] sizes){var g=new Grid();foreach(var n in sizes)g.RowDefinitions.Add(new RowDefinition{Height=Unit(n)});return g;}
  static Grid Cols(params double[] sizes){var g=new Grid();foreach(var n in sizes)g.ColumnDefinitions.Add(new ColumnDefinition{Width=Unit(n)});return g;}
  static T Put<T>(Panel grid,T item,int col=0,int row=0) where T:UIElement{Grid.SetColumn(item,col);Grid.SetRow(item,row);grid.Children.Add(item);return item;}
  static StackPanel Stack(bool across,params UIElement[] elements){
   var s=new StackPanel{Orientation=across?Orientation.Horizontal:Orientation.Vertical,VerticalAlignment=VerticalAlignment.Center};
   foreach(var v in elements)s.Children.Add(v);return s;
  }
  static Border Box(UIElement child,Brush bg,double radius=12,Brush stroke=null,double pad=0){
   return new Border{Background=bg,CornerRadius=new CornerRadius(radius),BorderBrush=stroke,Child=child,Padding=new Thickness(pad),BorderThickness=new Thickness(stroke==null?0:1)};
  }
  Border Card(UIElement child,double pad=0){return Box(child,skin.Card,17,skin.Edge,pad);}
  Button ButtonOf(object content,Action action,Brush bg=null,double height=36,double width=0,string hint=null){
   var btn=new Button{Content=content,Background=bg??Brushes.Transparent,Height=height,Foreground=skin.Ink,VerticalAlignment=VerticalAlignment.Center};
   if(width>0)btn.Width=width;
   if(action!=null)btn.Click+=(o,e)=>{try{action();}catch(Exception error){Notify(Util.Message(error));}};
   if(!String.IsNullOrWhiteSpace(hint)){btn.ToolTip=hint;AutomationProperties.SetName(btn,hint);}
   return btn;
  }
  Button Btn(string label,Action action,string icon=null,bool primary=false,double height=36){
   var fg=primary?Brushes.White:skin.Ink;
   var name=Txt(label,13.5,fg,true);
   var btn=ButtonOf(icon==null?(object)name:Stack(true,Art.Glyph(icon,fg,17),MarginOf(name,7)),action,primary?skin.Button:skin.Strong,height);
   btn.Padding=Space(15,3,15,3);if(!primary){btn.BorderThickness=new Thickness(1);btn.BorderBrush=skin.Line;}
   AutomationProperties.SetName(btn,label);return btn;
  }
  Button IconButton(string icon,string hint,Action action,double size=34,Brush bg=null){
   var btn=ButtonOf(Art.Glyph(icon,skin.Sub,icon=="more"?20:17),action,bg,size,size,hint);btn.Padding=new Thickness(0);return btn;
  }
  Border Dot(Brush c,int size=7){return new Border{Width=size,Height=size,CornerRadius=new CornerRadius(20),Background=c,VerticalAlignment=VerticalAlignment.Center};}
  Border Badge(string value,Brush color=null,Brush background=null){
   var b=Box(Txt(value,12,color??skin.Accent,true),background??skin.Soft,8);b.Padding=Space(9,4,9,4);b.VerticalAlignment=VerticalAlignment.Center;b.HorizontalAlignment=HorizontalAlignment.Left;return b;
  }
  Border Separator(){return new Border{Background=skin.Line,Height=1,VerticalAlignment=VerticalAlignment.Bottom};}
  ScrollViewer Scroll(UIElement child){return new ScrollViewer{Content=child,VerticalScrollBarVisibility=ScrollBarVisibility.Auto,HorizontalScrollBarVisibility=ScrollBarVisibility.Disabled,PanningMode=PanningMode.VerticalOnly};}
  internal string initialPlan="";
  bool Edited(){return Dirty()&&Util.J(plan)!=initialPlan;}
  internal bool Dirty(){return baseline!=""&&Util.J(plan)!=baseline;}
  void UndoPlan(){
   // Return to the persisted plan, including an empty first-run profile.
   // Recreate the comparison snapshot after deserialization, never from the draft.
   plan=Util.Read<Plan>(baseline);initialPreset=false;
   initialPlan=baseline=Util.J(plan);
   query="";filter="全部";Draw();
  }
  internal void Changed(){DropPresets();Draw();}
  Border notice;
  void Flash(string text,bool warning=false){
   if(notice!=null)root.Children.Remove(notice);
   var panel=Stack(true,Art.Glyph(warning?"info":"check",warning?skin.Warm:skin.Good,18),MarginOf(Para(text,13,skin.Ink),8));
   panel.MaxWidth=445;
   var item=Box(panel,skin.Surface,12,skin.Edge);item.Padding=Space(16,9,16,9);
   item.VerticalAlignment=VerticalAlignment.Bottom;item.HorizontalAlignment=HorizontalAlignment.Center;
   item.Margin=Space(0,0,0,Edited()?91:28);item.IsHitTestVisible=false;
   var host=root;notice=Put(host,item);
   var timeout=new DispatcherTimer{Interval=TimeSpan.FromSeconds(warning?5:3)};
   timeout.Tick+=(s,e)=>{timeout.Stop();host.Children.Remove(item);if(notice==item)notice=null;};timeout.Start();
  }
  void BackgroundJob<T>(Func<T> work,Action<T> done,Action<Exception> fail){
   Task.Run(work).ContinueWith(t=>{
    var err=t.Exception;
    if(closing)return;
    Dispatcher.BeginInvoke(new Action(()=>{if(closing)return;try{if(err!=null)fail(err.GetBaseException());else done(t.Result);}catch(Exception ex){Notify(Util.Message(ex));}}));
   });
  }
  void Renew(){
   if(busy)return;
   if(page==IndependentPage){RefreshIndependent();return;}
   if(Edited())Confirm("刷新当前订阅","重新读取订阅会放弃未应用的编辑。","放弃并刷新",()=>LoadAll(false,false));
   else LoadAll(false,false);
  }
  internal void LoadAll(bool preserve,bool applied){
   busy=true;CloseDialog();layout.IsEnabled=false;Footer();var old=session;
   bool localOnly=standalone;
   BackgroundJob(()=>{
    Session cur=null;string error="";
    if(!localOnly)try{cur=Session.Open(page==3);}catch(Exception e){error=Util.Message(e);}
    if(cur!=null)cur.Engine.Rules.Clear();
    var paths=Catalog.RunningPaths();
    var items=inventory.Count==0?Catalog.Scan(paths):inventory;
    var vpn=ReadVpns(cur==null?new Engine():cur.Engine,paths,cur);
    return new{cur,error,items,initial=cur==null?new Plan():Plan.Initial(),paths,vpn,front=Catalog.WindowApps()};
   },result=>{
    busy=false;layout.IsEnabled=true;loaded=true;running=result.paths;foreground=result.front;lastActive=DateTime.UtcNow;session=result.cur;inventory=result.items;offline=session==null;problem=result.error;
    engine=offline?new Engine():session.Engine;
    AcceptSnapshot(result.vpn);
    if(offline)page=localApps.Apps.Count>0||page==IndependentPage?IndependentPage:VpnPage;
    else if(old==null&&page==VpnPage)page=0;
    if(!preserve||old==null||session==null||old.Profile.Uid!=session.Profile.Uid){
     var installed=session==null?null:session.Existing;
     bool restored=applied||session!=null&&session.History().Length>0;
     plan=installed!=null?Util.Clone(installed.Plan):restored?new Plan():result.initial;
     baseline=Util.J(installed==null?new Plan():installed.Plan);
     initialPlan=Util.J(plan);initialPreset=!offline&&installed==null&&!restored;
    }
    Draw();if(applied&&!offline)Flash("已保存并核验规则，新连接生效。");
   },ex=>{busy=false;loaded=true;offline=true;session=null;engine=new Engine();page=VpnPage;problem=Util.Message(ex);Draw();});
  }
  internal void Draw(){
   if(Icon!=Art.Logo(skin.Id))Icon=Art.Logo(skin.Id);
   Resources["Over"]=Skin.B(skin.Dark?"15FFFFFF":"10033754");Resources["Focus"]=skin.Accent;Resources["Thumb"]=Skin.B(skin.Dark?"4EFFFFFF":"3D426777");
   Resources["Ink"]=skin.Ink;Resources["Edge"]=skin.Edge;Resources["Surface"]=skin.Surface;
   Background=skin.Base;Foreground=skin.Ink;
   root=new Grid{Background=skin.Base};if(WindowState==WindowState.Maximized)root.Margin=new Thickness(7);
   Content=root;dialog=null;dialogBack=null;appRows=null;appScroll=null;filtered=null;
   groups=otherSection=activeSection=null;activeScroll=null;activeRows=null;activeList=null;activeCard=null;
   activeCount=otherCount=null;
   bool narrow=Width<975;
   layout=Put(root,Cols(narrow?182:206,-1));
   var side=Put(layout,new Border{Background=skin.Panel,BorderBrush=skin.Edge,BorderThickness=Space(0,0,1,0)});side.Child=Side();
   var zone=Put(layout,Rows(30,-1),1);
   var title=Put(zone,new Grid{Background=Brushes.Transparent});Drag(title);
   var sys=Stack(true,IconButton("min","最小化",()=>WindowState=WindowState.Minimized,29),IconButton("max","最大化 / 还原",Maximise,29),IconButton("close","关闭",Close,29));
   sys.HorizontalAlignment=HorizontalAlignment.Right;Put(title,MarginOf(sys,0,3,10));
   main=Put(zone,Rows(Height<640?45:54,-1,0),0,1);
   main.Margin=narrow?Space(17,0,17,15):Space(29,0,29,21);
   header=Put(main,Cols(-1,0,0,0));header.Margin=Space(0,0,0,9);
   body=Put(main,new Grid(),0,1);foot=Put(main,new Grid(),0,2);
   var h=Put(header,Cols(0,-1));Put(h,Txt(Titles[page],24,skin.Ink,true));
   if(session!=null&&page==0){
    var t=Put(h,MarginOf(Txt(session.Profile.Title,12.5,skin.Sub),15,5,16),1);t.ToolTip="当前订阅  ·  每份订阅独立保存";
   }
   if(!loaded){Put(body,Txt(standalone?"正在识别本机出口与应用…":"正在识别本机 VPN、应用与分流配置…",15,skin.Sub));}
   else if(page==VpnPage)LocalNetworkPage();
   else if(page==IndependentPage)IndependentView();
   else if(page==0)Applications();
   else if(page==1)Routes();
   else if(page==2)Domains();
   else if(page==3)Connections();
   else if(page==4)Yaml();
   else History();
   Footer();
  }
  void Maximise(){WindowState=WindowState==WindowState.Maximized?WindowState.Normal:WindowState.Maximized;}
  void Drag(FrameworkElement item){item.MouseLeftButtonDown+=(o,e)=>{if(e.Handled)return;if(e.ClickCount==2)Maximise();else if(e.LeftButton==MouseButtonState.Pressed)try{DragMove();}catch(InvalidOperationException){}};}
  Grid Side(){
   var g=Rows(88,-1,0,111);var logo=Cols(46,-1);logo.Background=Brushes.Transparent;Drag(logo);Put(g,MarginOf(logo,17,4,6,0));
   Put(logo,new Image{Source=Art.Logo(skin.Id),Width=42,Height=42});
   Put(logo,MarginOf(Stack(false,Txt("纯净ip配置器",16,skin.Ink,true),MarginOf(Txt("C H E N G X U",9.2,skin.Sub,true),1,3)),9),1);
   var watermark=new Image{Source=Brand.Draw(false),Width=160,Height=113,Opacity=skin.Dark?0.16:0.030,IsHitTestVisible=false,VerticalAlignment=VerticalAlignment.Bottom};
   Put(g,watermark,0,1);g.SizeChanged+=(o,e)=>watermark.Visibility=g.ActualHeight>670?Visibility.Visible:Visibility.Hidden;
   var menus=Stack(false);menus.VerticalAlignment=VerticalAlignment.Top;menus.Margin=Space(13,5,13);
   foreach(int i in offline?new[]{IndependentPage,VpnPage}:new[]{0,IndependentPage,1,VpnPage,2,3,4,5}){
    int index=i;bool sel=page==i;var color=sel?skin.Accent:skin.Ink;
    if(i==4)menus.Children.Add(MarginOf(Box(null,skin.Edge,0),11,11,11,16));
    if(i==4)((Border)menus.Children[menus.Children.Count-1]).Height=1;
    var line=Cols(23,-1);Put(line,Art.Glyph(Signs[i],sel?color:skin.Sub,18));Put(line,MarginOf(Txt(Titles[i],14,color,sel),11),1);
    var b=ButtonOf(line,()=>{page=index;Draw();if(index==3&&session!=null&&!testMode)RefreshConnections();},sel?skin.Nav:null,Height<655?34:40);
    b.Padding=Space(12,0,12,0);b.HorizontalContentAlignment=HorizontalAlignment.Stretch;
    AutomationProperties.SetName(b,Titles[i]);menus.Children.Add(MarginOf(b,0,0,0,Height<655?2:5));
   }
   if(offline)StandaloneMenu(menus);
   Put(g,Scroll(menus),0,1);
   var settings=Cols(22,-1,20);Put(settings,Art.Glyph("settings",skin.Sub,18));Put(settings,MarginOf(Txt("设置与外观",13.5,skin.Ink),10),1);Put(settings,Art.Glyph("next",skin.Sub,15),2);
   var open=ButtonOf(settings,Settings,null,37,0,"设置与外观");open.HorizontalContentAlignment=HorizontalAlignment.Stretch;
   Put(g,MarginOf(open,14,5,14,6),0,2);
   bool ok=!offline&&loaded;
   var bottom=Rows(34,31);var line2=Put(bottom,Cols(15,-1,27));
   Put(line2,Dot(offline?skin.Accent:ok?Skin.B("19B57D"):skin.Warm,8));
   Put(line2,Txt(offline?"独立模式":"Clash Verge",13.4,skin.Ink,true),1);
   Put(line2,IconButton("refresh","刷新连接和状态 (F5)",Renew,26),2);
   var detail=Put(bottom,Cols(-1,0),0,1);
   var p=Put(detail,Txt(ok?"TUN "+(engine.Tun?"开启":"关闭"):busy?"读取中":offline?"本机出口":"未连接",12,offline||ok&&engine.Tun?skin.Sub:skin.Warm));
   p.ToolTip=ok?engine.Version+"  ·  "+engine.Mode+"  ·  端口 "+engine.Port:problem;
   Exit current;
   if(ok&&engine.Exits.TryGetValue(engine.Leaf(engine.Main),out current)&&Engine.Usable(current.Name)){
    Button ping=null;
    var value=current.Delay>0?current.Delay+" ms":"测速";
    ping=ButtonOf(Stack(true,Art.Glyph("signal",skin.Sub,14),MarginOf(Txt(value,12,skin.Sub),4)),()=>Ping(current,ping),null,26,0,"Clash 主策略节点最近延迟，点击通过该节点请求 Google 204 测试页");
    ping.Padding=Space(3,0,3,0);Put(detail,ping,1);
   }else if(offline){
    var connect=ButtonOf(Txt("接入 Clash",12,skin.Accent,true),ShowControllerHelp,null,25,68,"接入 Clash Verge");
    connect.Padding=Space();Put(detail,connect,1);
   }
   else Put(detail,Txt(ok?engine.Mode:"—",12,skin.Sub),1);
   var card=Box(bottom,skin.Card,13,skin.Edge);card.Padding=Space(12,7,10,6);
   Put(g,MarginOf(card,13,0,13,20),0,3);return g;
  }
  internal void Settings(){
   var view=Stack(false);
   string desktop=testMode?previewDesktop:ThemeLink.Desktop;
   var title=Cols(50,-1);Put(title,new Image{Source=Art.Logo(skin.Id),Height=39,Width=39});
   Put(title,MarginOf(Stack(false,Txt("纯净ip配置器",15,skin.Ink,true),Txt("CHENGXU   /   CX    "+ProductVersion.Value,11.5,skin.Sub)),9),1);
   view.Children.Add(title);view.Children.Add(Label("外观"));
   var colors=Cols(-1,-1,-1,-1);
   for(int i=0;i<4;i++){
    int index=i;var chip=new Image{Source=Art.Logo(i),Width=23,Height=23};
    var item=ButtonOf(Stack(true,chip,MarginOf(Txt(Skin.Names[i],12.5,i==skin.Id?skin.Accent:skin.Ink,true),6)),()=>{
      bool same=skin.Id==index;
      if(!same){Util.Atomic(ThemeFile,index.ToString());skin=new Skin(index);}
      bool failed=false;
      if(ThemeLink.Owned(desktop))try{ThemeLink.Create(desktop,index,same);}catch{failed=true;}
      Draw();Settings();
      if(failed)Notify("已保存窗口主题，桌面图标未能同步。请检查文件是否可写，再点「修复图标」。");
     },i==skin.Id?skin.Soft:skin.Field,39);
    item.BorderThickness=new Thickness(1);item.BorderBrush=i==skin.Id?skin.Accent:skin.Edge;item.Padding=new Thickness(3);
    AutomationProperties.SetName(item,Skin.Names[i]);Put(colors,MarginOf(item,0,0,5),i);
   }
   view.Children.Add(colors);
   var shortcut=Cols(-1,0);
   var state=testMode&&desktop==""?ThemeLink.Status.Missing:ThemeLink.Inspect(desktop,skin.Id);
   bool current=state==ThemeLink.Status.Current,missing=state==ThemeLink.Status.Missing;
   string label=current?"桌面图标已同步 · "+Skin.Names[skin.Id]:missing?"让桌面快捷方式跟随主题":state==ThemeLink.Status.Pending?"桌面图标与当前主题不一致":state==ThemeLink.Status.Foreign?"同名快捷方式属于其他安装或已修改。请从桌面快捷方式打开对应版本后调整。":"暂时无法读取桌面快捷方式。";
   Put(shortcut,MarginOf(Para(label,12.5,current?skin.Good:missing?skin.Sub:skin.Warm),0,0,9));
   if(state==ThemeLink.Status.Foreign||state==ThemeLink.Status.Unavailable)Put(shortcut,Btn("重新检查",Settings,"refresh",false,32),1);
   else Put(shortcut,Btn(current?"刷新图标":missing?"创建桌面快捷方式":"修复图标",()=>{
    Util.Require(!testMode||desktop!="","预览模式不会更改桌面。");ThemeLink.Create(desktop,skin.Id,true);Settings();
   },current?"refresh":"laptop",false,32),1);
   view.Children.Add(MarginOf(shortcut,0,10));view.Children.Add(Label("未配置应用的默认行为"));
   if(offline)view.Children.Add(Para("独立启动只影响兼容程序和终端。手动开启进程接管时，系统路由和 DNS 也会临时改变。",13));
   else view.Children.Add(Choice(ScopeText(),plan.Scope=="keep"?"沿用 Clash 原有规则":"此设置会改变未单独配置的应用",Scope,false,"filter"));
   view.Children.Add(Label("本机数据目录"));
   view.Children.Add(Para(Util.Root,13,skin.Ink));
   view.Children.Add(MarginOf(Para("独立启动与出口验证使用 Cloudflare 检查公网 IP 和加密 DNS。纯净度评分来自 ipnet.coffee，主动测速会访问 Google。",12),0,8));
   Dialog("设置与外观",view,null,Btn("完成",CloseDialog,null,true),544);
  }
  void Footer(){
   if(foot==null)return;foot.Children.Clear();foot.Margin=new Thickness(0);
   if(!busy&&(!Edited()||offline||page==IndependentPage))return;
   foot.Margin=Space(0,11,0,0);
   var g=Cols(-1,0,0,0);g.Height=54;
   var message=busy?(applying?"正在核验并热加载…":"正在读取本机配置…"):offline?problem:"方案有未保存的更改";
   var info=Put(g,Cols(20,-1));
   Put(info,Art.Glyph("info",offline?skin.Warm:skin.Accent,16));
   var t=Put(info,MarginOf(Txt(message,13,skin.Ink,true),6,0,8),1);t.ToolTip=message;
   if(!busy&&!offline){
    var cancel=ButtonOf(Txt("撤销更改",13,skin.Sub,true),UndoPlan,null,32);
    Put(g,MarginOf(cancel,0,0,8),1);
    if(page!=4)Put(g,MarginOf(Btn("预览规则",()=>{page=4;Draw();},null,false,33),0,0,8),2);
   }
   if(!busy)Put(g,Btn(offline?"重新连接":"应用规则",()=>{if(offline)Renew();else ConfirmApply();},offline?"refresh":"check",true,34),3);
   var card=Box(g,skin.Card,14,skin.Edge);card.Padding=Space(15,0,10,0);Put(foot,card);
  }
 }
}

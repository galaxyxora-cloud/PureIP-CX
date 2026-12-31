using System;
using System.Windows;
using System.Windows.Controls;
using System.Windows.Media;
using System.Windows.Media.Imaging;
using System.IO;
using System.Linq;
using System.Text;
using System.Collections.Generic;
using System.Windows.Threading;
using System.Diagnostics;
namespace PureIP {
 internal class Capture {
  static void Shot(MainWindow w,string output,int width=1120,int height=770,double factor=1){
   w.Width=width;w.Height=height;
   var element=(FrameworkElement)w.Content;
   element.Measure(new Size(width,height));element.Arrange(new Rect(0,0,width,height));element.UpdateLayout();
   Dispatcher.CurrentDispatcher.Invoke(DispatcherPriority.Loaded,new Action(()=>{}));element.UpdateLayout();
   var bmp=new RenderTargetBitmap((int)(width*factor),(int)(height*factor),96*factor,96*factor,PixelFormats.Pbgra32);
   bmp.Render(element);var encoder=new PngBitmapEncoder();encoder.Frames.Add(BitmapFrame.Create(bmp));
   using(var f=File.Create("build\\"+output+".png"))encoder.Save(f);
   Console.WriteLine(output+" "+width+" x "+height);
  }
  static IEnumerable<T> Nodes<T>(DependencyObject root)where T:DependencyObject{
   if(root is T)yield return (T)root;
   for(int i=0;i<VisualTreeHelper.GetChildrenCount(root);i++){
    foreach(var node in Nodes<T>(VisualTreeHelper.GetChild(root,i)))yield return node;
   }
  }
  static void VpnExamples(MainWindow w){
   var http=new VpnSource{Title="Local Client",Owner="LocalClient.exe",Port=10809,Pid=4180,Hint="http",Source="系统代理",Suggested=true,Binding=Util.Hash("demo-local")};
   var socks=new VpnSource{Title="Proxy Core",Owner="ProxyCore.exe",Port=20808,Pid=4520,Hint="socks5",Source="环境变量",Suggested=true,Binding=Util.Hash("demo-socks")};
   var extra=new VpnSource{Title="Office Client",Owner="OfficeClient.exe",Port=35080,Pid=1988,Source="本机进程",Binding=Util.Hash("office")};
   var nic=new VpnSource{Title="工作隧道",Adapter="工作隧道",Owner="WireGuard Tunnel",Source="WireGuard",Routes="有 IPv4 默认路由",Suggested=true,Binding=Util.Hash("demo-nic")};
   var vpn=new VpnSource{Title="公司内网",Adapter="公司内网",Owner="WAN Miniport (IKEv2)",Source="Windows VPN / PPP",Routes="未见 IPv4 全网路由",Suggested=true,Binding=Util.Hash("corp")};
   w.vpns=new VpnDiscovery{Items=new List<VpnSource>{http,socks,extra,nic,vpn}};
   var saved=http.Create("http");saved.Name="工作代理";saved.Id="localdemo";w.favorites=new VpnBook();w.favorites.Saved.Add(saved);
  }
  static void LocalAppExamples(MainWindow w){
   var primary=w.favorites.Saved.Single();
   var socks=w.vpns.Items.First(x=>x.Port==20808).Create("socks5");socks.Name="开发代理";
   var nic=w.vpns.Items.First(x=>x.Title=="工作隧道").Create("direct");nic.Name="工作隧道";
   var browser=new IndependentApp{Id="browser12345",Name="Google Chrome",Path=@"C:\Program Files\Google\Chrome\Application\chrome.exe",Route=nic,Folder=true};
   browser.Sites.Add(new IndependentSite{Host="example.org",Route=primary});
   browser.Sites.Add(new IndependentSite{Host="ads.example.org",Route=new LocalRoute{Kind="reject"}});
   browser.Pins[CaptureRules.Identity(nic)]="203.0.113.8";
   var editor=new IndependentApp{Id="editor123456",Name="Visual Studio Code",Path=@"C:\Program Files\Microsoft VS Code\Code.exe",Route=socks};
   editor.Sites.Add(new IndependentSite{Host="example.net",Suffix=false,Route=nic});
   w.localApps=new IndependentBook{Apps=new List<IndependentApp>{browser,editor,
    new IndependentApp{Name="Microsoft Edge",Path=@"C:\Program Files (x86)\Microsoft\Edge\Application\msedge.exe",Route=primary},
    new IndependentApp{Name="PowerShell",Path=@"C:\Windows\System32\WindowsPowerShell\v1.0\powershell.exe",Route=socks},
    new IndependentApp{Name="curl",Path=@"C:\Windows\System32\curl.exe",Route=nic}}};
   w.localApps.Validate();
  }
  static void Interactions(MainWindow w){
   Util.Require(w.skin.Id==2,"default blue");
   w.Draw();
   Action layout=()=>{
    var frame=(FrameworkElement)w.Content;
    frame.Measure(new Size(1040,660));frame.Arrange(new Rect(0,0,1040,660));frame.UpdateLayout();
    Dispatcher.CurrentDispatcher.Invoke(DispatcherPriority.Loaded,new Action(()=>{}));frame.UpdateLayout();
   };
   Action<string> click=s=>{
    layout();
    var b=Nodes<Button>((FrameworkElement)w.Content).Where(btn=>btn.IsEnabled).FirstOrDefault(btn=>System.Windows.Automation.AutomationProperties.GetName(btn)==s||Nodes<TextBlock>(btn).Any(t=>t.Text==s));
    if(b==null)throw new Exception("Missing control "+s);b.RaiseEvent(new RoutedEventArgs(Button.ClickEvent));layout();
   };
   var suggestions=Util.Clone(w.plan);
   click("Google Chrome 智能");
   Util.Require(w.plan.Programs.Count==1&&w.plan.Programs[0].Preset=="chrome","clicking a suggested mode enables only that app");
   w.plan=Util.Clone(suggestions);w.initialPreset=true;w.initialPlan=Util.J(w.plan);w.Draw();
   click("快速切换");click("固定节点");click("东京 01");
   Util.Require(w.plan.Programs.Count==0,"changing default does not enable presets");
   w.plan=Util.Clone(suggestions);w.initialPreset=true;w.initialPlan=Util.J(w.plan);w.Draw();
   click("Google Chrome 出站线路");click("固定节点");click("新加坡 02");
   Util.Require(w.plan.Programs.Count==1&&w.plan.Programs[0].Target=="fixed:新加坡 02","new pin does not activate untouched presets");
   click("撤销更改");Util.Require(w.plan.Programs.Count==0,"new profile revert leaves no active rule");
   w.plan=suggestions;w.initialPreset=false;w.baseline=w.initialPlan=Util.J(w.plan);w.Draw();
   click("运行中");Util.Require(w.filter=="运行中","live filter");
   click("已配置");Util.Require(w.filter=="已配置","filter");
   click("Google Chrome 全局");Util.Require(w.plan.Programs[0].Mode=="full","mode");
   click("Google Chrome 全局");Util.Require(!w.plan.Programs.Any(a=>a.Preset=="chrome"),"toggle off");
   click("全部");click("Google Chrome 智能");Util.Require(w.plan.Programs.Any(a=>a.Preset=="chrome"&&a.Mode=="smart"),"toggle on");
   click("快速切换");click("固定节点");click("东京 01");Util.Require(w.plan.Default=="fixed:东京 01","select fixed");
   click("Google Chrome 出站线路");click("固定节点");click("新加坡 02");
   Util.Require(w.plan.Programs.Single(p=>p.Preset=="chrome").Target=="fixed:新加坡 02"&&w.plan.Default=="fixed:东京 01","per-app independent");
   click("编辑 Google Chrome");click("检查子进程");click("确定");click("加入方案");
   click("全部");Nodes<TextBox>((FrameworkElement)w.Content).First().Text="记事本";
   click("记事本 选线路");click("东京 01");click("清空搜索");
   Util.Require(w.plan.Programs[0].Target=="fixed:东京 01"&&w.plan.Programs[0].Mode=="full","one click pin");
   click("记事本 规则");click("添加域名");
   Nodes<TextBox>((FrameworkElement)w.Content).First(t=>t.IsEnabled).Text="EXAMPLE.invalid";
   click("固定 · 东京 01");click("策略组");click("主策略组");click("保存域名");
   click("未匹配的请求");click("拦截");click("使用规则");
   var notes=w.plan.Programs.Single(p=>p.Name=="记事本");
   Util.Require(notes.Mode=="rules"&&notes.Sites.Single().Host=="example.invalid"&&notes.Sites[0].Target=="node:主策略组"&&notes.Fallback=="reject","per-app domain uses a group with reject fallback");
   click("记事本 专属规则");click("添加域名");click("取消");click("取消");
   Util.Require(notes.Sites.Count==1,"cancel on nested rule");
   click("编辑 记事本");click("启用专属终端");click("加入方案");
   notes=w.plan.Programs.Single(p=>p.Name=="记事本");
   Util.Require(notes.TerminalPort>=1024&&Compiler.Build(w.plan,w.engine,false).Preview().Contains("IN-NAME,"+notes.Inbound()),"dedicated terminal preview");
   click("YAML 预览");click("按应用查看");click("记事本");
   var subset=Nodes<TextBox>((FrameworkElement)w.Content).Single(t=>t.IsReadOnly).Text;
   Util.Require(subset.Contains("listeners:")&&subset.Contains("example.invalid")&&!subset.Contains("PureIP_chrome"),"scoped preview");
   click("应用分流");
   click("IP 纯净度");
   Util.Require(Nodes<TextBlock>((FrameworkElement)w.Content).Any(t=>t.Text.Contains("ipnet.coffee")),"provider disclosure before check");
   click("取消");
   w.ShowReading("default",Quality.Parse(@"{""ip"":""203.0.113.7"",""score"":98,""data_complete"":false}"));layout();
   Util.Require(Nodes<TextBlock>((FrameworkElement)w.Content).Any(t=>t.Text.Contains("数据有限")),"incomplete result label");click("完成");
   click("终端代理");click("使用 Clash 规则");click("CMD");
   Util.Require(Nodes<TextBlock>((FrameworkElement)w.Content).Any(t=>t.Text.StartsWith("set \"HTTP_PROXY=")),"CMD commands");
   click("PowerShell");
   Util.Require(Nodes<TextBlock>((FrameworkElement)w.Content).Any(t=>t.Text.StartsWith("$env:HTTP_PROXY=")),"PowerShell commands");
   click("取消");click("完成");click("全部");
   var colors=new HashSet<string>();
   var scratch=Path.Combine(Util.Root,"isolated-desktop");Directory.CreateDirectory(scratch);
   w.previewDesktop=scratch;
   click("设置与外观");
   click("创建桌面快捷方式");
   string lnk=Directory.GetFiles(scratch,"*.lnk").Single();
   foreach(int id in new[]{0,1,3,2}){
    click(Skin.Names[id]);Util.Require(w.skin.Id==id&&MainWindow.ReadTheme()==id&&w.Icon==Art.Logo(id),"theme persistence");
    Util.Require(ThemeLink.Inspect(scratch,id)==ThemeLink.Status.Current&&ThemeLink.Inspect(scratch,(id+1)%4)==ThemeLink.Status.Pending,"actual shortcut color follows UI");
    Util.Require(File.ReadAllBytes(ThemeLink.ReadIcon(lnk)).SequenceEqual(Brand.Ico(id)),"shortcut renders the selected ICO");
    var frame=(BitmapSource)w.Icon;var bytes=new byte[frame.PixelWidth*frame.PixelHeight*4];
    frame.CopyPixels(bytes,frame.PixelWidth*4,0);colors.Add(Util.Hash(Convert.ToBase64String(bytes)));
   }
   Util.Require(colors.Count==4,"unique CX icons");
   string pathBefore=ThemeLink.ReadIcon(lnk);
   click("刷新图标");
   Util.Require(pathBefore!=ThemeLink.ReadIcon(lnk)&&ThemeLink.Inspect(scratch,2)==ThemeLink.Status.Current,"refresh uses another icon path");
   click("完成");
   byte[] first=File.ReadAllBytes(lnk);
   ThemeLink.Create(scratch,1);
   Util.Require(ThemeLink.Owned(scratch)&&!first.SequenceEqual(File.ReadAllBytes(lnk)),"theme link update");
   string previousIcon=ThemeLink.ReadIcon(lnk);
   File.Move(previousIcon,previousIcon+".absent");
   Util.Require(ThemeLink.Owned(scratch)&&ThemeLink.Inspect(scratch,1)==ThemeLink.Status.Pending,"missing icon not reported synced");
   click("设置与外观");click("修复图标");click("完成");
   Util.Require(ThemeLink.Inspect(scratch,2)==ThemeLink.Status.Current,"repair after icon loss");
   string changedIcon=ThemeLink.ReadIcon(lnk);
   File.WriteAllText(changedIcon,"custom");
   Util.Require(ThemeLink.Inspect(scratch,2)==ThemeLink.Status.Pending,"detect broken icon");
   click("设置与外观");click("午夜蓝");click("完成");
   Util.Require(ThemeLink.Inspect(scratch,2)==ThemeLink.Status.Current&&File.ReadAllText(changedIcon)=="custom","same theme repair preserves foreign icon");
   string marker=Path.Combine(Util.Root,"desktop-link.txt");
   using(var locked=new FileStream(marker,FileMode.Open,FileAccess.Read,FileShare.Read)){
    bool refused=false;try{ThemeLink.Create(scratch,3);}catch(IOException){refused=true;}
    Util.Require(refused&&ThemeLink.Inspect(scratch,2)==ThemeLink.Status.Current,"stamp failure leaves shortcut intact");
   }
   File.WriteAllText(lnk,"custom");
   bool protectedFile=false;
   try{ThemeLink.Create(scratch,0);}catch(InvalidOperationException){protectedFile=true;}
   Util.Require(protectedFile&&File.ReadAllText(lnk)=="custom","preserve foreign shortcut");
   Util.Require(ThemeLink.Inspect(scratch,0)==ThemeLink.Status.Foreign,"foreign shortcut UI");
   Console.WriteLine("PASS four actual themed shortcuts, refresh, missing and changed ICO, locked mark and foreign link");
   click("设置与外观");click("沿用 Clash 规则");click("应用白名单");Util.Require(w.plan.Scope=="list","scope");
   click("域名与 DNS");click("添加域名");
   var field=Nodes<TextBox>((FrameworkElement)w.Content).First(t=>t.IsEnabled);field.Text="DEMO.invalid";click("1.1.1.1");click("保存规则");
   Util.Require(w.plan.Domains.Single().Host=="demo.invalid"&&w.plan.Domains.Single().DnsViaRoute&&w.plan.Domains.Single().Dns=="https://1.1.1.1/dns-query","encrypted routed DNS default");
   click("预览规则");Util.Require(Nodes<TextBox>((FrameworkElement)w.Content).Any(t=>t.Text.Contains("demo.invalid")),"preview");
   click("历史备份");click("连接检查");click("节点与链路");click("添加本地 VPN");click("HTTP");click("取消");
   click("应用分流");var box=Nodes<TextBox>((FrameworkElement)w.Content).First();box.Text="__missingName__";layout();
   Util.Require(Nodes<TextBlock>((FrameworkElement)w.Content).Any(t=>t.Text.Contains("没有匹配")),"search");
   click("清空搜索");Util.Require(w.query=="","clear");
   click("Google Chrome 直连");Util.Require(Nodes<TextBlock>((FrameworkElement)w.Content).Any(t=>t.Text=="本地网卡直出"),"direct label");
   Util.Require(!Nodes<Button>((FrameworkElement)w.Content).Any(b=>System.Windows.Automation.AutomationProperties.GetName(b)=="Google Chrome 出站线路"),"direct cannot select a node");
   click("撤销更改");Util.Require(w.query==""&&w.plan.Scope=="keep","revert");
   Util.Require(!w.Dirty()&&Util.J(w.plan)==w.initialPlan,"cancel restores original plan content");
   Util.Require(!Nodes<Button>((FrameworkElement)w.Content).Any(b=>System.Windows.Automation.AutomationProperties.GetName(b)=="应用规则"),"action hidden when clean");
   click("Google Chrome 智能");click("Google Chrome 全局");
   Util.Require(w.plan.Programs[0].Name=="Google Chrome","floated to top");
   Console.WriteLine("PASS WPF button interactions, choose route, mode, scope, domain DNS, pages, app filter, search");
   VpnExamples(w);click("本机 VPN");click("按进程查找");
   Nodes<TextBox>((FrameworkElement)w.Content).First(t=>t.IsEnabled).Text="35080";layout();
   click("OfficeClient.exe   ·   35080");click("SOCKS5");click("开始验证");click("加入应用分流");
   Util.Require(w.plan.Locals.Single().Kind=="socks5"&&w.plan.Locals[0].Port==35080&&w.page==0,"import unknown client");
   click("Google Chrome 出站线路");click("本地 VPN");click("Office Client · 35080");
   Util.Require(w.plan.Programs.Single(a=>a.Preset=="chrome").Target==w.plan.Locals[0].Key(),"assign imported proxy to app");
   click("撤销更改");Util.Require(!w.Dirty()&&w.plan.Locals.Count==0,"undo imported route");
   click("本机 VPN");click("独立模式");click("切换模式");
   Util.Require(w.offline&&w.standalone&&w.page==MainWindow.VpnPage,"switch to local mode");
   click("工作代理 使用");click("终端代理");click("CMD");
   Util.Require(Nodes<TextBlock>((FrameworkElement)w.Content).Any(t=>t.Text.Contains("--vpn localdemo")),"favorite terminal disconnected");
   click("取消");click("启动应用");click("返回");click("完成");
   click("工作隧道 查看");click("使用网卡");
   click("终端代理");
   Util.Require(Nodes<TextBlock>((FrameworkElement)w.Content).Any(t=>t.Text.Contains("--adapter ")),"NIC uses bound relay");
   click("取消");
   click("IP 纯净度");
   Util.Require(Nodes<TextBlock>((FrameworkElement)w.Content).Any(t=>t.Text.Contains("加密 DNS")&&t.Text.Contains("不使用系统 DNS")),"DNS disclosure");
   click("取消");click("完成");
   click("分流说明");click("取消");
   var originalApps=w.inventory;
   w.inventory=new List<ProgramRule>{new ProgramRule{Name="Demo Editor",Path=@"D:\Demo Editor\Editor.exe"}};
   click("独立分流");click("添加应用");click("Demo Editor");click("选择本机出口");click("工作隧道");click("使用网卡");
   click("添加域名");
   Nodes<TextBox>((FrameworkElement)w.Content).Single(x=>x.IsEnabled).Text="Example.Org.";
   click("包含子域名");click("选择其他出口");click("工作代理");click("确认域名");
   click("添加域名");Nodes<TextBox>((FrameworkElement)w.Content).Single(x=>x.IsEnabled).Text="blocked.example.org";
   click("拦截");click("确认域名");click("保存分流");
   var savedApp=IndependentBook.Open().Apps.Single();
   Util.Require(w.page==MainWindow.IndependentPage&&savedApp.Route.Kind=="direct"&&savedApp.Sites.Count==2&&savedApp.Resolve("example.org").Port==10809&&savedApp.Resolve("a.example.org").Kind=="direct"&&savedApp.Resolve("blocked.example.org").Kind=="reject","independent app persisted");
   click("Demo Editor 启动");click("取消");click("Demo Editor 终端");click("CMD");
   Util.Require(Nodes<TextBlock>((FrameworkElement)w.Content).Any(t=>t.Text.Contains("--run --local-app "+savedApp.Id)&&!t.Text.Contains("Out-Host")),"CMD local-app");
   click("PowerShell");Util.Require(Nodes<TextBlock>((FrameworkElement)w.Content).Any(t=>t.Text.Contains("Out-Host")),"PowerShell local-app");click("取消");
   click("Demo Editor 更多");click("验证出口和 DNS");click("取消");click("完成");
   click("Demo Editor 更多");click("创建桌面快捷方式");click("创建");
   var shortcut=Path.Combine(w.previewDesktop,"Demo Editor · CX 分流.lnk");
   Util.Require(File.Exists(shortcut),"independent shortcut written to test desktop");
   bool linkRefused=false;try{ThemeLink.AppShortcut(w.previewDesktop,savedApp);}catch(InvalidOperationException){linkRefused=true;}
   Util.Require(linkRefused&&File.ReadAllText(lnk)=="custom","preserve existing shortcuts");
   var result=savedApp.Providers().ToDictionary(CaptureRules.Identity,v=>Reading.From("203.0.113.7","JP"));
   w.ShowIndependentResult(savedApp,result);click("锁定这些 IP");
   Util.Require(IndependentBook.Open().Apps.Single().Pins.Count==2,"pins saved");
   click("Demo Editor 更多");click("验证出口和 DNS");click("解除锁定");click("确认解除");
   Util.Require(IndependentBook.Open().Apps.Single().Pins.Count==0,"pins cleared");
   click("进程接管");click("使用说明");click("返回");click("取消");
   click("Demo Editor 编辑分流");click("移除 blocked.example.org");click("取消");
   Util.Require(IndependentBook.Open().Apps.Single().Sites.Count==2,"discard edit");
   click("Demo Editor 更多");click("移除分流");click("确认移除");
   Util.Require(IndependentBook.Open().Apps.Count==0&&!w.Dirty(),"removed independently");
   w.inventory=originalApps;click("本机 VPN");
   Console.WriteLine("PASS independent NIC app, per-domain proxy and reject, saved rules, command examples, IP locks, capture disclosure, discard and remove");
   var custom=w.vpns.Items.Single(x=>x.Port==35080);
   w.vpns.Items.Clear();w.vpns.Items.Add(custom);
   w.favorites.Saved.Clear();w.favorites.Saved.Add(custom.Create("socks5"));
   w.Draw();layout();
   var cards=Nodes<TextBlock>((FrameworkElement)w.Content).Select(t=>t.Text).ToList();
   Util.Require(cards.Any(t=>t.Contains("本机代理 1"))&&!cards.Any(t=>t.Contains("暂未识别")),"saved unknown provider counted as available");
   Util.Require(!w.Dirty(),"standalone UI did not alter the subscription");
   Console.WriteLine("PASS WPF local discovery, custom port selection, application import and undo, offline actions and adapter boundaries");
   var originalDirectory=Profile.DirectoryPath;
   try{
    Profile.DirectoryPath=Path.Combine(Util.Root,"missing-profile");
    foreach(bool forced in new[]{false,true}){
     var target=new MainWindow(true,forced);
     target.Draw();target.LoadAll(false,false);
     var sw=Stopwatch.StartNew();
     while(target.busy&&sw.ElapsedMilliseconds<12000){
      Dispatcher.CurrentDispatcher.Invoke(DispatcherPriority.Background,new Action(()=>{}));
      System.Threading.Thread.Sleep(10);
     }
     Util.Require(target.loaded&&!target.busy&&target.session==null&&target.offline&&target.page==MainWindow.VpnPage,"local fallback startup");
     Util.Require((target.problem=="")==forced&&!Directory.Exists(Profile.DirectoryPath)&&!target.Dirty(),"standalone skips unavailable profile and keeps data");
     target.Close();
    }
   }finally{Profile.DirectoryPath=originalDirectory;}
   Console.WriteLine("PASS automatic fallback and explicit standalone initialization without a profile");
  }
  [STAThread]static int Main(string[] args){
   try{
    Console.OutputEncoding=Encoding.UTF8;
    var app=new Application();
    Util.Root=Path.Combine(AppDomain.CurrentDomain.BaseDirectory,"ui-test-"+Guid.NewGuid().ToString("N"));
    var w=new MainWindow(true);
    w.plan=Plan.Initial();w.inventory=Catalog.Scan();w.baseline=Util.J(new Plan());w.loaded=true;w.initialPlan=Util.J(w.plan);w.initialPreset=true;w.running=Catalog.RunningPaths();
    if(args.Contains("live")){
     w.session=Session.Open();w.engine=w.session.Engine;
    }else{
     w.engine=new Engine{Main="主策略组",Tun=true,Port=7897,Mode="rule",Version="local"};
     w.engine.Exits.Add("主策略组",new Exit{Name="主策略组",Type="Selector",Now="东京 01",IsGroup=true});
     w.engine.Exits.Add("东京 01",new Exit{Name="东京 01",Type="Socks5"});
     w.engine.Exits.Add("新加坡 02",new Exit{Name="新加坡 02",Type="Shadowsocks"});
     if(args.Contains("docs")||args.Contains("check")){
      foreach(var entry in new[]{new[]{"cursor","Cursor"},new[]{"antigravity","Antigravity"}})
       if(!w.plan.Programs.Any(p=>p.Preset==entry[0]))w.plan.Programs.Add(new ProgramRule{Id=entry[0],Name=entry[1],Path=@"D:\Apps\"+entry[1]+"\\"+entry[1]+".exe",Preset=entry[0],Children=true});
      if(!w.inventory.Any(a=>a.Name=="记事本"))w.inventory.Add(new ProgramRule{Name="记事本",Path=Util.Sys(@"System32\notepad.exe"),Mode="off",SystemApp=true});
      w.initialPlan=Util.J(w.plan);
     }
    }
    if(args.Contains("check")){Interactions(w);return 0;}
    if(args.Contains("docs")){
     w.inventory=w.inventory.Where(a=>new[]{"notepad.exe","mspaint.exe","Code.exe","msedge.exe","mstsc.exe","taskmgr.exe","powershell.exe","curl.exe"}.Contains(Path.GetFileName(a.Path),StringComparer.OrdinalIgnoreCase)).ToList();
     var extra=new ProgramRule{Name="记事本",Path=Util.Sys(@"System32\notepad.exe"),Mode="direct",SystemApp=true};
     w.inventory.RemoveAll(a=>a.Path==extra.Path);
     w.plan.Programs.Add(extra);w.plan.Programs.Last(a=>a.Preset=="antigravity").Target="fixed:[US] Santa Clara 04";
     w.plan.Programs.Last(a=>a.Preset=="cursor").Target="fixed:新加坡 02";
     var cursor=w.plan.Programs.Last(a=>a.Preset=="cursor");
     cursor.TerminalPort=17330;
     var browser=w.plan.Programs.Last(a=>a.Preset=="chrome");
     browser.Mode="rules";
     browser.Sites.Add(new AppSite{Host="example.org",Target="node:主策略组"});
     browser.Sites.Add(new AppSite{Host="docs.example.org",Target="fixed:新加坡 02",Suffix=false});
     w.engine.Exits.Add("[US] Santa Clara 04",new Exit{Name="[US] Santa Clara 04",Type="AnyTLS",Delay=152});
     w.engine.Exits["东京 01"].Delay=46;
     w.initialPreset=false;w.baseline=w.initialPlan=Util.J(w.plan);
     w.running=new HashSet<string>(w.plan.Programs.Where(a=>a.Preset=="cursor"||a.Preset=="antigravity").Select(a=>a.Path));
     w.Width=1120;w.Height=785;
     for(int i=0;i<4;i++){w.skin=new Skin(i);w.Draw();Shot(w,"theme"+i,1120,785);}
     w.skin=new Skin(2);w.Draw();w.ChooseRoute("fixed:新加坡 02",s=>{},true,false);Shot(w,"nodes",1120,785);
     w.Draw();w.TerminalOptions(cursor);Shot(w,"terminal",1120,785);
     w.Draw();w.SiteRules(browser,p=>{});Shot(w,"sites",1120,785);
     w.Draw();w.ChooseCheck("default");Shot(w,"choose-ip",1120,785);
     var sample=Quality.Parse(@"{""ip"":""203.0.113.8"",""location"":{""country_code"":""JP""},""network"":{""asn"":""AS64500"",""isp"":""示例网络""},""type"":""datacenter"",""score"":65,""data_complete"":true,""flags"":{""proxy"":false,""vpn"":false,""tor"":false,""datacenter"":true,""mobile"":false},""blacklist"":{""listed"":0,""checked"":6},""factors"":[{""points"":-35,""label"":""机房 / 云服务器""}]}");
     sample.At=DateTime.Today.AddHours(10).AddMinutes(25);
     w.Draw();w.ShowReading("default",sample);Shot(w,"quality",1120,785);
     Util.Root=@"D:\Apps\纯净ip配置器\CX-Data";w.Draw();w.Settings();Shot(w,"settings",1120,785);
     w.MinWidth=800;w.MinHeight=490;
     w.Width=925;w.Height=615;w.Draw();Shot(w,"small",925,615);
     w.Width=840;w.Height=505;w.Draw();Shot(w,"compact",840,505);
     w.Draw();w.TerminalOptions(cursor);Shot(w,"small-terminal",840,505);
     w.Draw();w.ShowReading("default",sample);Shot(w,"small-quality",840,505);
     w.Width=1050;w.Height=704;w.Draw();Shot(w,"scale",1050,704,1.5);
     VpnExamples(w);w.page=MainWindow.VpnPage;w.Width=1120;w.Height=785;w.Draw();Shot(w,"vpn",1120,785);
     w.VpnDetails(w.favorites.Saved.Single());Shot(w,"vpn-actions",1120,785);
     w.offline=true;
     for(int i=0;i<4;i++){w.skin=new Skin(i);w.Draw();Shot(w,"standalone"+i,1120,785);}
     w.skin=new Skin(2);w.Draw();
     w.LocalTerminal(w.favorites.Saved.Single());Shot(w,"standalone-terminal",1120,785);
     LocalAppExamples(w);w.page=MainWindow.IndependentPage;
     for(int i=0;i<4;i++){w.skin=new Skin(i);w.Draw();Shot(w,"independent"+i,1120,785);}
     w.skin=new Skin(2);w.Draw();var sampleApp=w.localApps.Apps.First();
     w.EditIndependent(Util.Clone(sampleApp));Shot(w,"independent-rules",1120,785);
     w.IndependentTerminal(sampleApp,null);Shot(w,"independent-terminal",1120,785);
     w.CaptureOptions();Shot(w,"independent-capture",1120,785);
     w.ShowIndependentResult(sampleApp,sampleApp.Providers().ToDictionary(CaptureRules.Identity,v=>v.Kind=="direct"?Reading.From("203.0.113.8","JP"):Reading.From("198.51.100.25","SG")));
     Shot(w,"independent-dns",1120,785);
     w.Width=840;w.Height=505;w.Draw();Shot(w,"small-independent",840,505);
     w.EditIndependent(Util.Clone(sampleApp));Shot(w,"small-independent-rules",840,505);
     w.page=MainWindow.VpnPage;
     w.Width=840;w.Height=505;w.Draw();Shot(w,"small-vpn",840,505);
     w.VpnDetails(w.favorites.Saved.Single());Shot(w,"small-vpn-actions",840,505);
     w.LocalCheck(w.vpns.Items.First(x=>x.IsAdapter).Create("direct"));Shot(w,"small-vpn-check",840,505);
     w.vpns=new VpnDiscovery();w.favorites=new VpnBook();w.Draw();Shot(w,"empty-vpn",840,505);
     return 0;
    }
    for(int i=0;i<4;i++){w.skin=new Skin(i);w.Draw();Shot(w,"theme"+i);}
    w.skin=new Skin(2);w.Width=925;w.Height=615;w.Draw();Shot(w,"small",925,615);
    w.Width=840;w.Height=505;w.MinWidth=800;w.MinHeight=490;w.Draw();Shot(w,"compact",840,505);
    w.Width=1120;w.Height=770;w.Draw();Shot(w,"scale",1050,704,1.5);
    w.Width=1120;w.Height=770;w.Draw();w.ChooseRoute("node:",s=>{},true,false);Shot(w,"choose");
    w.Draw();w.EditLocal(null);Shot(w,"local");
    w.Draw();w.EditDomain(null);Shot(w,"domain");
    for(int i=1;i<=5;i++){w.page=i;w.Draw();Shot(w,"page"+i);}
    w.page=0;w.Draw();w.ConfirmApply();Shot(w,"confirm");
    Console.WriteLine("render complete");
    return 0;
   }catch(Exception e){Console.WriteLine(e);return 1;}
  }
 }
}

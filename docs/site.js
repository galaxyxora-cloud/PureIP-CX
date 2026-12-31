'use strict';

const $ = selector => document.querySelector(selector);
const themeColors = ['#f5faf9', '#f7f9fd', '#091425', '#0d1117'];

function choose(selector, apply) {
  const buttons = document.querySelectorAll(selector);
  buttons.forEach(button => {
    button.addEventListener('click', () => {
      buttons.forEach(item => item.setAttribute('aria-pressed', String(button === item)));
      apply(button);
    });
  });
}

function renderPreview() {
  const button = $('[data-skin][aria-pressed=true]');
  const theme = button.dataset.skin;
  const name = button.textContent.trim();
  const screen = $('[data-screen][aria-pressed=true]').dataset.screen;
  const [prefix, hint] = {
    independent: ['独立分流-', '独立分流，显示应用、默认出口和专属终端'],
    local: ['独立模式-', '本机 VPN，显示示例代理、收藏和 VPN 网卡'],
    apps: ['', 'Clash 应用分流界面，显示示例节点']
  }[screen];
  const file = prefix + name + '.png';
  document.documentElement.dataset.theme = theme;
  $('meta[name="theme-color"]').content = themeColors[theme];
  $('#brand').src = 'cx-' + theme + '.png';
  $('link[rel="icon"]').href = $('#brand').src;
  $('#preview').alt = name + '主题的' + hint;
  $('#preview').src = file;
  $('#full').href = file;
}
choose('[data-skin]', renderPreview);
choose('[data-screen]', renderPreview);

function updateRoute(){
  const node = $('[data-node][aria-pressed=true]').dataset.node;
  const selected = $('[data-site][aria-pressed=true]');
  const routes = {
    group: [node, '跟随策略组', 'switch', 'example.org 跟随策略组。切换 Clash 节点时，Cursor 和它的专属终端仍固定在新加坡。'],
    fixed: ['新加坡 02', '固定节点', 'lock', 'docs.example.org 命中更具体的域名规则，优先使用固定节点。切换主策略不会改变它的出口。'],
    other: ['系统路由', '直连', 'direct', '这个网站没有命中 Chrome 的专属域名。这份示例将其他请求设为直连。']
  };
  const [target, label, icon, description] = routes[selected.dataset.site];
  $('#current').textContent = target;
  $('#site-name').textContent = selected.textContent;
  $('#route-label').textContent = label;
  $('#route-icon').setAttribute('href', '#' + icon);
  $('#explain').textContent = description;
}
choose('[data-node]', updateRoute);
choose('[data-site]', updateRoute);

choose('[data-demo]', button => {
  const independent = button.dataset.demo === 'independent';
  $('#independent-demo').hidden = !independent;
  $('#clash-demo').hidden = independent;
  $('#demo-heading').textContent = independent ? '一个应用，两个出口' : '切换节点和网站，看看谁会跟着变';
});

function updateIndependent() {
  const status = $('[data-check][aria-pressed=true]').dataset.check;
  const destination = $('[data-destination][aria-pressed=true]');
  const [check, stop] = {
    ready: ['已通过', ''],
    failed: ['DNS 失败', '加密 DNS 对照查询未通过，应用和专属终端均不启动。不会尝试系统 DNS。'],
    changed: ['IP 变化', '检测到出口与已锁定的 IP 不符，停止启动。请先核实 VPN 线路，确认后再重新验证。']
  }[status];
  const [label, result, info] = {
    rule: ['域名例外', '工作代理', 'example.org 命中专属域名。浏览器和它的终端都会使用工作代理，其他网站仍使用默认的工作隧道。'],
    block: ['拦截规则', '拒绝请求', 'ads.example.org 命中范围更小的拦截规则。专属端口不会把这个域名发给解析服务。'],
    default: ['默认出口', '工作隧道', '未匹配专属域名时，应用和它的终端都走默认的 VPN 网卡。']
  }[destination.dataset.destination];
  $('#check-result').textContent = check;
  $('#independent-host').textContent = destination.textContent;
  $('#independent-rule').textContent = stop ? '验证未通过' : label;
  $('#independent-target').textContent = $('#independent-curl').textContent = stop ? '未启动' : result;
  $('#independent-explain').textContent = stop || info;
}
choose('[data-check]', updateIndependent);
choose('[data-destination]', updateIndependent);

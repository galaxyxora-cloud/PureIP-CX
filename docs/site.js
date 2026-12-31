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
  const local = $('[data-screen][aria-pressed=true]').dataset.screen === 'local';
  const file = (local ? '独立模式-' : '') + name + '.png';
  document.documentElement.dataset.theme = theme;
  $('meta[name="theme-color"]').content = themeColors[theme];
  $('#brand').src = 'cx-' + theme + '.png';
  $('link[rel="icon"]').href = $('#brand').src;
  $('#preview').alt = name + (local ? '主题的独立模式，显示示例代理、收藏和 VPN 网卡' : '主题的应用分流界面，显示示例线路');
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

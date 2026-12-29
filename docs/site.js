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

choose('[data-skin]', button => {
  const theme = button.dataset.skin;
  const name = button.textContent.trim();
  document.documentElement.dataset.theme = theme;
  $('meta[name="theme-color"]').content = themeColors[theme];
  $('#brand').src = 'cx-' + theme + '.png';
  $('link[rel="icon"]').href = $('#brand').src;
  $('#preview').alt = name + '主题的应用分流界面，显示示例线路';
  $('#preview').src = name + '.png';
  $('#full').href = name + '.png';
});

choose('[data-node]', button => {
  $('#current').textContent = button.dataset.node;
});
